#include "gpf/runtime.hpp"

#include "gpf/platform.hpp"

#include <algorithm>
#include <exception>
#include <map>
#include <set>
#include <utility>

namespace gpf {
namespace {

void set_reason(std::string* target, const std::string& value) {
  if (target != nullptr) *target = value;
}

// A store belongs to one site of one federation for as long as it exists. It is asked before it is
// opened, because opening advances the store epoch and fences the process that owns the store. A
// manifest that cannot be read is left to DurableStore::open, which reports why.
Status refuse_foreign_store(const SiteConfig& config) {
  const std::filesystem::path manifest = config.store_directory / "MANIFEST";
  if (!platform::path_exists(manifest)) return Status::success();
  auto text = platform::read_file(manifest, 1024 * 1024);
  if (!text) return Status::success();
  auto parsed = JsonValue::parse(*text);
  if (!parsed || !parsed->is_object()) return Status::success();
  auto federation = parsed->require_string("federation");
  auto member = parsed->require_string("member");
  auto site = parsed->require_string("site");
  if (!federation || !member || !site) return Status::success();
  if (*federation == config.federation.to_string() && *member == config.member.to_string() &&
      *site == config.site.to_string()) {
    return Status::success();
  }
  return Status::failure(ErrorCode::Divergent, "the store belongs to another site",
                         *site + " of " + *member + " in " + *federation);
}

// The decision to accept or to refuse one bundle. It carries no time, so the same decision about a
// repeated delivery has the same identity.
Receipt bundle_receipt(const SiteConfig& config, const PolicyBundle& bundle, ReceiptKind kind,
                       const char* reason_code, const std::string& detail) {
  Receipt receipt;
  receipt.federation = config.federation;
  receipt.member = config.member;
  receipt.site = config.site;
  receipt.bundle = bundle.id;
  receipt.global_generation = bundle.global_generation;
  receipt.kind = kind;
  receipt.reason_code = reason_code;
  receipt.detail = detail;
  receipt.bundle_digest = bundle.integrity_digest;
  return receipt;
}

Receipt accepted_receipt(const SiteConfig& config, const PolicyBundle& bundle) {
  return bundle_receipt(config, bundle, ReceiptKind::Accepted, "accepted",
                        "bundle accepted for activation");
}

// Decodes the answer to one request. A coordinator that names the request it answers must name
// this one; the released one leaves the field empty except in acknowledgements.
Result<Envelope> decode_answer(const std::string& frame, SequenceNumber request, MessageType expected,
                               const char* missing) {
  auto envelope = decode_frame(frame);
  if (!envelope.ok()) return envelope;
  if (envelope->type != expected) {
    return Result<Envelope>::failure(ErrorCode::MalformedInput, missing,
                                     message_type_name(envelope->type));
  }
  if (!envelope->reply_to.is_nil() && envelope->reply_to != request) {
    return Result<Envelope>::failure(ErrorCode::MalformedInput,
                                     "federation answered another request",
                                     std::to_string(envelope->reply_to.value));
  }
  return envelope;
}

// What one receipt report may hold. The frame has room for the envelope besides.
constexpr std::size_t kMaxReportBytes = limits::kMaxWireMessageBytes - 64 * 1024;
// How many messages in a row may find nothing recorded before the rest waits for the next report.
// More than it takes to single out one refused receipt among the most a message holds.
constexpr std::size_t kMaxEmptyAnswers = 32;

}  // namespace

const char* site_event_kind_name(SiteEventKind kind) noexcept {
  switch (kind) {
    case SiteEventKind::StoreOpened: return "store-opened";
    case SiteEventKind::BundleAccepted: return "bundle-accepted";
    case SiteEventKind::BundleRejected: return "bundle-rejected";
    case SiteEventKind::OverrideRegistered: return "override-registered";
    case SiteEventKind::OverrideRefused: return "override-refused";
    case SiteEventKind::PolicyApplied: return "policy-applied";
    case SiteEventKind::ConflictRecorded: return "conflict-recorded";
    case SiteEventKind::Connected: return "connected";
    case SiteEventKind::Disconnected: return "disconnected";
    case SiteEventKind::ReceiptsReported: return "receipts-reported";
    case SiteEventKind::Shutdown: return "shutdown";
    case SiteEventKind::CallbackFailed: return "callback-failed";
  }
  return "unknown";
}

// ---------------------------------------------------------------------------------------
// SiteRuntime
// ---------------------------------------------------------------------------------------

SiteRuntime::SiteRuntime() = default;

SiteRuntime::~SiteRuntime() {
  // Destruction never delivers a callback. A listener commonly captures objects that were created
  // after this runtime and are therefore already destroyed when it is destroyed, which made an
  // event delivered from here a use-after-scope waiting to happen. An explicit shutdown() still
  // reports the shutdown event; the destructor only releases resources.
  auto status = shutdown_internal(false);
  (void)status;
}

Result<std::unique_ptr<SiteRuntime>> SiteRuntime::open(const SiteConfig& config) {
  if (config.federation.is_nil() || config.member.is_nil() || config.site.is_nil()) {
    return Result<std::unique_ptr<SiteRuntime>>::failure(
        ErrorCode::InvalidArgument, "site configuration needs federation, member and site identities");
  }
  if (config.worker_threads == 0 || config.worker_threads > limits::kMaxWorkerThreads) {
    return Result<std::unique_ptr<SiteRuntime>>::failure(
        ErrorCode::InvalidArgument, "worker thread count is outside the supported range",
        std::to_string(config.worker_threads));
  }
  const Status own_store = refuse_foreign_store(config);
  if (!own_store.ok()) return Result<std::unique_ptr<SiteRuntime>>::failure(own_store.error);
  StoreOpenOptions options;
  options.directory = config.store_directory;
  options.identity.federation = config.federation;
  options.identity.member = config.member;
  options.identity.site = config.site;
  options.identity.created_at = Timestamp{platform::system_now_millis()};
  // The store draws its own identity: one derived from the configured seed is the same for every
  // site that keeps the default.

  auto store = DurableStore::open(options);
  if (!store.ok()) return Result<std::unique_ptr<SiteRuntime>>::failure(store.error);

  auto runtime = std::unique_ptr<SiteRuntime>(new SiteRuntime());
  runtime->config_ = config;
  runtime->store_ = std::make_unique<DurableStore>(std::move(*store.value));
  auto replayed = recover_site_state(*runtime->store_);
  if (!replayed) return Result<std::unique_ptr<SiteRuntime>>::failure(replayed.error);
  runtime->state_ = std::move(*replayed.value);
  runtime->state_.identity = runtime->store_->identity();
  {
    // Delegated authority and revocations are durable: a restart during a partition must neither
    // forget what was revoked nor what was delegated.
    std::lock_guard<std::mutex> lock(runtime->mutex_);
    const Status restored = runtime->restore_ledger_locked(Timestamp{platform::system_now_millis()});
    if (!restored.ok()) return Result<std::unique_ptr<SiteRuntime>>::failure(restored.error);
  }
  runtime->pending_receipts_ = runtime->state_.receipts;
  runtime->last_contact_at_ = runtime->state_.last_federation_contact;
  runtime->status_.store_epoch = runtime->store_->epoch();
  runtime->status_.authority_epoch = runtime->state_.authority_epoch;
  runtime->status_.accepted_bundles = runtime->state_.accepted_bundles.size();
  runtime->status_.local_bundles = runtime->state_.local_bundles.size();
  runtime->status_.overrides = runtime->state_.overrides.size();
  runtime->status_.receipts = runtime->state_.receipts.size();
  runtime->status_.conflicts = runtime->state_.conflicts.size();
  runtime->status_.pending_receipts = runtime->pending_receipts_.size();
  runtime->status_.applied_global_generation = runtime->state_.applied_global_generation;
  runtime->status_.local_generation = runtime->state_.local_generation;
  if (runtime->state_.has_catalog) runtime->catalog_ = runtime->state_.catalog;
  {
    std::lock_guard<std::mutex> lock(runtime->mutex_);
    runtime->complete_acceptance_receipts_locked();
  }
  runtime->start_workers();
  runtime->emit(SiteEvent{SiteEventKind::StoreOpened, recovery_outcome_name(runtime->store_->recovery().outcome),
                          runtime->store_->recovery().detail, PolicyBundleId{}, OverrideId{},
                          Generation{}, runtime->store_->recovery().records_replayed});
  return Result<std::unique_ptr<SiteRuntime>>::success(std::move(runtime));
}

void SiteRuntime::start_workers() {
  workers_started_ = true;
  const std::size_t count = config_.worker_threads;
  workers_.reserve(count);
  for (std::size_t i = 0; i < count; ++i) {
    workers_.emplace_back([this] { worker_loop(); });
  }
  status_.worker_threads = count;
}

void SiteRuntime::stop_workers() {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    stopping_ = true;
    status_.stopping = true;
    queue_.clear();
    status_.queued_tasks = 0;
  }
  // Both populations must be woken: the workers so they can return, and any caller blocked on a
  // queued compilation, whose task was just abandoned by clearing the queue. Without the second
  // notification a caller waits for a completion that no worker will ever publish.
  work_available_.notify_all();
  work_finished_.notify_all();
  // Workers are joined without holding the state lock: they only need the queue lock to finish.
  for (std::thread& worker : workers_) {
    if (worker.joinable()) worker.join();
  }
  workers_.clear();
  workers_started_ = false;
  std::lock_guard<std::mutex> lock(mutex_);
  status_.worker_threads = 0;
}

Status SiteRuntime::shutdown() { return shutdown_internal(true); }

Status SiteRuntime::shutdown_internal(bool report_event) {
  std::shared_ptr<net::Socket> socket;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (stopped_) return Status::success();
    stopped_ = true;
    stopping_ = true;
    status_.stopping = true;
    status_.connected = false;
    status_.partitioned = true;
    socket = std::move(socket_);
    socket_.reset();
  }
  // A synchronization or a report of another thread may be waiting on this socket. Ending both
  // directions wakes it; the socket itself lives until the last of them has let go of it.
  if (socket != nullptr) (void)socket->shutdown_both();
  socket.reset();
  stop_workers();
  if (store_ != nullptr) {
    const Status status = store_->close();
    if (!status.ok()) return status;
  }
  if (report_event) {
    emit(SiteEvent{SiteEventKind::Shutdown, "shutdown", "site runtime stopped", PolicyBundleId{},
                   OverrideId{}, Generation{}, status().receipts});
  }
  return Status::success();
}

void SiteRuntime::set_listener(SiteEventListener listener) {
  std::lock_guard<std::mutex> lock(mutex_);
  listener_ = std::move(listener);
}

void SiteRuntime::set_membership(MembershipBinding membership) {
  std::lock_guard<std::mutex> lock(mutex_);
  membership_ = std::move(membership);
  ++policy_revision_;
}

void SiteRuntime::emit(const SiteEvent& event) const {
  SiteEventListener listener;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    listener = listener_;
  }
  if (!listener) return;
  // A throwing callback is contained here: it must never unwind through a locked region or
  // through a caller that is committing durable state.
  std::string failure;
  try {
    listener(event);
    return;
  } catch (const std::exception& error) {
    failure = error.what();
  } catch (...) {
    failure = "the listener threw something that is no exception";
  }
  // It is reported once, to the same listener; a listener that fails on that report as well is
  // not asked again.
  try {
    listener(SiteEvent{SiteEventKind::CallbackFailed, "callback-failed",
                       std::string(site_event_kind_name(event.kind)) + ": " + failure, event.bundle,
                       event.override_id, event.generation, 1});
  } catch (...) {
    return;
  }
}

void SiteRuntime::worker_loop() {
  while (true) {
    std::shared_ptr<CompileTask> task;
    {
      std::unique_lock<std::mutex> lock(mutex_);
      work_available_.wait(lock, [this] { return stopping_ || !queue_.empty(); });
      if (stopping_ && queue_.empty()) return;
      task = queue_.front();
      queue_.pop_front();
      status_.queued_tasks = queue_.size();
    }
    if (task == nullptr) continue;
    Result<EffectivePolicy> result;
    try {
      result = build_effective(*task);
    } catch (const std::exception& error) {
      // An exception that leaves a worker thread ends the process.
      result = Result<EffectivePolicy>::failure(ErrorCode::Internal, "compilation failed", error.what());
    } catch (...) {
      result = Result<EffectivePolicy>::failure(ErrorCode::Internal, "compilation failed");
    }
    {
      std::lock_guard<std::mutex> lock(mutex_);
      task->result = std::move(result);
      task->done = true;
    }
    work_finished_.notify_all();
  }
}

Result<EffectivePolicy> SiteRuntime::build_effective(const CompileTask& task) const {
  EffectivePolicyInput input;
  input.federation = task.state.identity.federation;
  input.member = task.state.identity.member;
  input.site = task.state.identity.site;
  input.now = task.now;
  input.accepted_bundles = task.state.accepted_bundles;
  input.local_bundles = task.state.local_bundles;
  input.overrides = task.state.overrides;
  input.capabilities = task.state.capabilities;
  input.capability_catalog = task.catalog;
  input.runtime_version = config_.runtime_version;
  input.authority = &task.ledger;
  input.membership = &task.membership;
  input.partitioned = task.partitioned;
  input.last_contact_at = task.last_contact_at;
  // Bundles are verified when they are accepted and again when durable state is replayed, so the
  // compiler validates structure without recomputing the same digests on every activation.
  input.verify_bundle_integrity = false;
  // Qualified: the member function of the same name takes a clock, not an input structure.
  return gpf::compile_effective_policy(input);
}

Result<EffectivePolicy> SiteRuntime::compile_effective_policy(Timestamp now) {
  std::unique_lock<std::mutex> lock(mutex_);
  return compile_locked(now, lock);
}

// Compiles on a worker and returns with the state lock held, so that a caller who commits the
// result commits it against the state it was checked against.
Result<EffectivePolicy> SiteRuntime::compile_locked(Timestamp now, std::unique_lock<std::mutex>& lock) {
  if (stopping_) {
    return Result<EffectivePolicy>::failure(ErrorCode::Cancelled, "runtime is stopping");
  }
  if (queue_.size() >= limits::kMaxQueueDepth) {
    return Result<EffectivePolicy>::failure(ErrorCode::Busy, "compilation queue is full");
  }
  auto task = std::make_shared<CompileTask>();
  task->state = state_;
  task->membership = membership_;
  task->catalog = catalog_;
  task->ledger = ledger_;
  task->store_epoch = store_ != nullptr ? store_->epoch() : Epoch{};
  task->global_generation = state_.applied_global_generation;
  task->local_generation = state_.local_generation;
  task->policy_revision = policy_revision_;
  task->now = now;
  task->partitioned = status_.partitioned;
  task->last_contact_at = last_contact_at_;
  queue_.push_back(task);
  status_.queued_tasks = queue_.size();
  work_available_.notify_one();

  work_finished_.wait(lock, [&] { return task->done || stopping_; });
  if (!task->done) {
    return Result<EffectivePolicy>::failure(ErrorCode::Cancelled,
                                            "compilation was abandoned because the runtime stopped");
  }
  if (task->store_epoch != store_->epoch()) {
    ++status_.stale_compilations;
    return Result<EffectivePolicy>::failure(
        ErrorCode::Fenced, "compilation result belongs to an earlier store epoch",
        std::to_string(task->store_epoch.value) + " vs " + std::to_string(store_->epoch().value));
  }
  // The generations do not tell everything the policy is built from: an override registered under
  // the current local generation, a revocation, a grant, a catalog, a capability declaration, the
  // membership and the connection move on without them.
  if (task->global_generation != state_.applied_global_generation ||
      task->local_generation != state_.local_generation ||
      task->policy_revision != policy_revision_) {
    ++status_.stale_compilations;
    return Result<EffectivePolicy>::failure(
        ErrorCode::StaleGeneration, "state moved on while the compilation was running",
        std::to_string(task->global_generation.value) + "/" +
            std::to_string(task->local_generation.value));
  }
  ++status_.compilations;
  if (!task->result.ok()) return Result<EffectivePolicy>::failure(task->result.error);
  return task->result;
}

Status SiteRuntime::commit_locked(StoreRecordKind kind, const std::string& payload, Timestamp now) {
  auto expected = store_->last_sequence().next();
  if (!expected) return Status::failure(expected.error);
  StoreRecord record;
  record.kind = kind;
  record.writer_epoch = store_->epoch();
  record.sequence = *expected;
  record.at = now;
  record.payload = payload;
  record.payload_digest = Sha256::hash(payload);
  // Every open applies every record again, and one record that cannot be applied closes the store
  // for good. So it is tried before it is appended, against the counters it has to agree with;
  // callers have already looked for the same identity among what the state holds.
  PersistedSiteState trial;
  trial.identity = state_.identity;
  trial.applied_sequence = state_.applied_sequence;
  trial.applied_global_generation = state_.applied_global_generation;
  trial.local_generation = state_.local_generation;
  trial.next_receipt_sequence = state_.next_receipt_sequence;
  trial.authority_epoch = state_.authority_epoch;
  bool applied = false;
  const Status readable = apply_record(trial, record, applied);
  if (!readable.ok()) return readable;

  const Status appended = store_->append(kind, payload, now);
  if (!appended.ok()) return appended;
  record.sequence = store_->last_sequence();
  const Status status = apply_record(state_, record, applied);
  if (!status.ok()) return status;
  // Evidence does not change what the policy is built from; everything else does.
  if (kind != StoreRecordKind::ReceiptAppended && kind != StoreRecordKind::ConflictRecorded &&
      kind != StoreRecordKind::BundleActivated) {
    ++policy_revision_;
  }
  return Status::success();
}

Status SiteRuntime::restore_ledger_locked(Timestamp now) {
  ledger_.set_federation(config_.federation);
  ledger_.set_root_member(config_.root_member);
  const Status restored =
      ledger_.restore(state_.grants, state_.revocations, state_.authority_epoch, now);
  if (restored.ok()) return restored;
  // Delegations that cannot be trusted give nobody a right, but what was revoked stays revoked.
  return ledger_.restore(std::vector<AuthorityGrant>{}, state_.revocations, state_.authority_epoch, now);
}

void SiteRuntime::complete_acceptance_receipts_locked() {
  if (!store_->is_writable()) return;
  std::set<ReceiptId> known;
  for (const Receipt& receipt : state_.receipts) known.insert(receipt.id);
  for (const PolicyBundle& bundle : state_.accepted_bundles) {
    const Receipt receipt = accepted_receipt(config_, bundle);
    if (known.count(derive_receipt_id(receipt)) != 0) continue;
    // The process ended between the acceptance and its receipt. The decision is durable, so its
    // evidence follows now; what cannot be written now follows at the next open.
    if (!append_receipt_locked(receipt, Timestamp{platform::system_now_millis()}).ok()) return;
  }
}

Status SiteRuntime::append_receipt_locked(Receipt receipt, Timestamp now) {
  // Receipt identities are derived from the decision itself, so recording the same decision twice
  // is one receipt rather than two: duplicated delivery cannot inflate the evidence trail.
  const ReceiptId derived = derive_receipt_id(receipt);
  for (const Receipt& existing : state_.receipts) {
    if (existing.id == derived) return Status::success();
  }
  if (state_.receipts.size() >= limits::kMaxReceiptsPerSite) {
    return Status::failure(ErrorCode::TooLarge, "receipt log exceeds the configured limit",
                           std::to_string(state_.receipts.size()));
  }
  receipt.id = derived;
  receipt.sequence = state_.next_receipt_sequence;
  auto next = state_.next_receipt_sequence.next();
  if (!next) return Status::failure(next.error);
  const Status sealed = seal_receipt(receipt);
  if (!sealed.ok()) return sealed;
  const Status committed =
      commit_locked(StoreRecordKind::ReceiptAppended, encode_receipt_record(receipt), now);
  if (!committed.ok()) return committed;
  state_.next_receipt_sequence = *next;
  pending_receipts_.push_back(receipt);
  status_.receipts = state_.receipts.size();
  status_.pending_receipts = pending_receipts_.size();
  return Status::success();
}

bool SiteRuntime::authority_allows_bundle_locked(const PolicyBundle& bundle, Timestamp now,
                                                 std::string* reason) const {
  // Binding policy and other policy are different rights, and each right is limited to conflict
  // domains: every domain the bundle has rules in is asked for, never the bundle as a whole.
  std::set<std::string> mandatory_domains;
  std::set<std::string> other_domains;
  for (const Rule& rule : bundle.rules) {
    (rule.rule_class == RuleClass::Mandatory ? mandatory_domains : other_domains).insert(rule.domain);
  }
  // An empty bundle still needs an explicit right to publish.
  if (bundle.rules.empty()) other_domains.insert(std::string());
  for (const std::string& domain : mandatory_domains) {
    const AuthorityDecision decision = ledger_.evaluate(bundle.issuer_member,
                                                        AuthorityAction::PublishMandatory, bundle.scope,
                                                        domain, now, &membership_);
    if (!decision.granted()) {
      set_reason(reason, std::string("publish-mandatory:") + authority_outcome_name(decision.outcome));
      return false;
    }
  }
  for (const std::string& domain : other_domains) {
    const AuthorityDecision decision = ledger_.evaluate(bundle.issuer_member,
                                                        AuthorityAction::PublishPolicy, bundle.scope,
                                                        domain, now, &membership_);
    if (!decision.granted()) {
      set_reason(reason, std::string("publish-policy:") + authority_outcome_name(decision.outcome));
      return false;
    }
  }
  return true;
}

Status SiteRuntime::accept_bundle(const PolicyBundle& bundle, bool* accepted, std::string* reason_code) {
  if (accepted != nullptr) *accepted = false;
  const Status integrity = verify_bundle(bundle);
  if (!integrity.ok()) {
    set_reason(reason_code, "integrity-failure");
    emit(SiteEvent{SiteEventKind::BundleRejected, "integrity-failure", integrity.error.message, bundle.id,
                   OverrideId{}, bundle.global_generation, 0});
    return Status::success();
  }
  std::string denial;
  // The event is decided while the state is locked and delivered only after the lock is released:
  // emit() takes the state lock itself, so emitting from inside a locked region would deadlock.
  bool denied = false;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (bundle.federation != config_.federation) {
      set_reason(reason_code, "wrong-federation");
      return Status::success();
    }
    if (!bundle_applies_to_site(bundle, config_.member, config_.site)) {
      set_reason(reason_code, "not-applicable");
      return Status::success();
    }
    // A decision that was already made is answered before the publisher's authority is asked again:
    // a repeated delivery after a grant expired must not produce a second, contradictory receipt.
    for (const PolicyBundle& existing : state_.accepted_bundles) {
      if (existing.id == bundle.id) {
        if (existing.integrity_digest == bundle.integrity_digest) {
          const Status recorded = append_receipt_locked(accepted_receipt(config_, bundle),
                                                        Timestamp{platform::system_now_millis()});
          if (!recorded.ok()) return recorded;
          if (accepted != nullptr) *accepted = true;
          set_reason(reason_code, "already-accepted");
          return Status::success();
        }
        set_reason(reason_code, "divergent-content");
        return Status::success();
      }
    }
    if (!authority_allows_bundle_locked(bundle, Timestamp{platform::system_now_millis()}, &denial)) {
      set_reason(reason_code, reasons::kAuthorityDenied);
      const Status recorded = append_receipt_locked(
          bundle_receipt(config_, bundle, ReceiptKind::Rejected, reasons::kAuthorityDenied, denial),
          Timestamp{platform::system_now_millis()});
      if (!recorded.ok()) return recorded;
      denied = true;
    }
    if (denied) {
      // Reported after the lock is released, below.
    } else {
      if (state_.receipts.size() >= limits::kMaxReceiptsPerSite) {
        // An acceptance without its receipt is half a decision: refused before anything is written.
        return Status::failure(ErrorCode::TooLarge, "receipt log exceeds the configured limit",
                               std::to_string(state_.receipts.size()));
      }
      const Status committed = commit_locked(StoreRecordKind::BundleAccepted, encode_bundle_record(bundle),
                                             Timestamp{platform::system_now_millis()});
      if (!committed.ok()) return committed;
      status_.accepted_bundles = state_.accepted_bundles.size();
      status_.applied_global_generation = state_.applied_global_generation;
      if (accepted != nullptr) *accepted = true;
      set_reason(reason_code, "accepted");
      const Status recorded = append_receipt_locked(accepted_receipt(config_, bundle),
                                                    Timestamp{platform::system_now_millis()});
      if (!recorded.ok()) return recorded;
    }
  }
  if (denied) {
    emit(SiteEvent{SiteEventKind::BundleRejected, reasons::kAuthorityDenied, denial, bundle.id,
                   OverrideId{}, bundle.global_generation, 0});
    return Status::success();
  }
  emit(SiteEvent{SiteEventKind::BundleAccepted, "accepted", "bundle accepted", bundle.id, OverrideId{},
                 bundle.global_generation, 1});
  return Status::success();
}

Status SiteRuntime::register_override(const LocalOverride& record, bool* accepted,
                                      std::string* reason_code) {
  if (accepted != nullptr) *accepted = false;
  const Status validity = validate_override(record);
  if (!validity.ok()) {
    set_reason(reason_code, "invalid-override");
    return validity;
  }
  auto computed = compute_override_digest(record);
  if (!computed) return Status::failure(computed.error);
  if (*computed != record.digest) {
    set_reason(reason_code, "integrity-failure");
    return Status::failure(ErrorCode::IntegrityFailure, "override digest does not match content");
  }
  bool without_base = false;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (record.federation != config_.federation || record.member != config_.member ||
        record.site != config_.site) {
      set_reason(reason_code, "wrong-site");
      return Status::success();
    }
    const PolicyBundle* base = state_.find_bundle(record.target_bundle);
    if (base == nullptr || base->global_generation != record.target_bundle_generation ||
        base->integrity_digest != record.target_bundle_digest) {
      // An override must be bound to a generation this site actually holds. Without that base it
      // is not a local exception, it is an unattributable claim.
      set_reason(reason_code, reasons::kOverrideWithoutBase);
      without_base = true;
    } else {
      for (const LocalOverride& existing : state_.overrides) {
        if (existing.id == record.id) {
          if (existing.digest == record.digest) {
            if (accepted != nullptr) *accepted = true;
            set_reason(reason_code, "already-registered");
            return Status::success();
          }
          set_reason(reason_code, "divergent-content");
          return Status::success();
        }
      }
      if (state_.overrides.size() >= limits::kMaxOverridesPerSite) {
        return Status::failure(ErrorCode::TooLarge, "override log exceeds the configured limit");
      }
      const Status committed = commit_locked(StoreRecordKind::OverrideRegistered,
                                             encode_override_record(record), record.created_at);
      if (!committed.ok()) return committed;
      status_.overrides = state_.overrides.size();
      status_.local_generation = state_.local_generation;
      if (accepted != nullptr) *accepted = true;
      set_reason(reason_code, "registered");
    }
  }
  if (without_base) {
    emit(SiteEvent{SiteEventKind::OverrideRefused, reasons::kOverrideWithoutBase,
                   "no accepted generation matches the override's binding", record.target_bundle,
                   record.id, record.target_bundle_generation, 0});
    return Status::success();
  }
  emit(SiteEvent{SiteEventKind::OverrideRegistered, "registered", "local override registered",
                 record.target_bundle, record.id, record.local_generation, 1});
  return Status::success();
}

Status SiteRuntime::record_receipt(const Receipt& receipt) {
  std::lock_guard<std::mutex> lock(mutex_);
  return append_receipt_locked(receipt, receipt.at);
}

Status SiteRuntime::set_capabilities(const SiteCapabilitySnapshot& snapshot) {
  const Status validity = validate_capability_snapshot(snapshot);
  if (!validity.ok()) return validity;
  std::lock_guard<std::mutex> lock(mutex_);
  return commit_locked(StoreRecordKind::CapabilitySnapshotUpdated, encode_capability_record(snapshot),
                       Timestamp{platform::system_now_millis()});
}

Status SiteRuntime::ingest_sync(const SyncResponseMessage& response, Timestamp now,
                                std::size_t* accepted_count, std::size_t* rejected_count) {
  return apply_sync(response, Epoch{}, now, accepted_count, rejected_count);
}

Status SiteRuntime::apply_sync(const SyncResponseMessage& response, Epoch federation_epoch, Timestamp now,
                               std::size_t* accepted_count, std::size_t* rejected_count) {
  if (!response.complete) {
    // A partial view is refused rather than applied: acting on half a policy is worse than
    // waiting for a complete one.
    return Status::failure(ErrorCode::Indeterminate,
                           "federation sent an explicitly partial sync response");
  }
  {
    std::lock_guard<std::mutex> lock(mutex_);
    // The catalog and the whole authority trail are judged before the first record is written.
    if (response.has_catalog) {
      const Status validity = validate_capability_catalog(response.catalog);
      if (!validity.ok()) return validity;
    }
    std::vector<AuthorityGrant> grants = state_.grants;
    std::map<GrantId, Digest> known_grants;
    for (const AuthorityGrant& grant : grants) known_grants.emplace(grant.id, grant.digest);
    for (const AuthorityGrant& grant : response.grants) {
      if (grant.federation != config_.federation) {
        return Status::failure(ErrorCode::Divergent, "sync carries a grant of another federation",
                               grant.id.to_string());
      }
      const auto known = known_grants.emplace(grant.id, grant.digest);
      if (known.second) {
        grants.push_back(grant);
      } else if (known.first->second != grant.digest) {
        return Status::failure(ErrorCode::Divergent,
                               "sync carries a known grant identity with different content",
                               grant.id.to_string());
      }
    }
    std::vector<RevocationRecord> revocations = state_.revocations;
    std::map<RevocationId, Digest> known_revocations;
    for (const RevocationRecord& revocation : revocations) {
      known_revocations.emplace(revocation.id, revocation.digest);
    }
    for (const RevocationRecord& revocation : response.revocations) {
      if (revocation.federation != config_.federation) {
        return Status::failure(ErrorCode::Divergent, "sync carries a revocation of another federation",
                               revocation.id.to_string());
      }
      const auto known = known_revocations.emplace(revocation.id, revocation.digest);
      if (known.second) {
        revocations.push_back(revocation);
      } else if (known.first->second != revocation.digest) {
        return Status::failure(ErrorCode::Divergent,
                               "sync carries a known revocation identity with different content",
                               revocation.id.to_string());
      }
    }
    // The epoch only moves forward: an answer that names an older one brings nothing back.
    const Epoch epoch = std::max(state_.authority_epoch, federation_epoch);
    AuthorityLedger trail(config_.federation);
    trail.set_root_member(config_.root_member);
    const Status trusted = trail.restore(grants, revocations, epoch, now);
    if (!trusted.ok()) return trusted;

    // What takes authority away is written first, so that no crash leaves a grant behind without
    // the revocation that came with it.
    Status stored = Status::success();
    if (epoch > state_.authority_epoch) {
      stored = commit_locked(StoreRecordKind::AuthorityEpochAdvanced, encode_epoch_record(epoch), now);
    }
    for (std::size_t i = state_.revocations.size(); stored.ok() && i < revocations.size(); ++i) {
      stored = commit_locked(StoreRecordKind::RevocationApplied, encode_revocation_record(revocations[i]),
                             now);
    }
    for (std::size_t i = state_.grants.size(); stored.ok() && i < grants.size(); ++i) {
      stored = commit_locked(StoreRecordKind::AuthorityGrantAdded, encode_grant_record(grants[i]), now);
    }
    // The catalog is durable site state, not a transient cache: after a restart during a partition
    // the site must still know which capabilities exist so that "unsupported" and "not yet told"
    // stay different answers.
    if (stored.ok() && response.has_catalog &&
        (!state_.has_catalog || state_.catalog.generation < response.catalog.generation)) {
      stored = commit_locked(StoreRecordKind::CapabilityCatalogUpdated,
                             encode_catalog_record(response.catalog), now);
    }
    if (state_.has_catalog) catalog_ = state_.catalog;
    status_.authority_epoch = state_.authority_epoch;
    if (!stored.ok()) {
      // What did become durable counts from now on, exactly as it would after a restart.
      (void)restore_ledger_locked(now);
      return stored;
    }
    ledger_ = std::move(trail);
  }

  std::size_t accepted = 0;
  std::size_t rejected = 0;
  for (const PolicyBundle& bundle : response.bundles) {
    bool was_accepted = false;
    std::string reason;
    const Status status = accept_bundle(bundle, &was_accepted, &reason);
    if (!status.ok()) return status;
    if (was_accepted) {
      // A repeated delivery accepts nothing new.
      if (reason != "already-accepted") ++accepted;
    } else if (reason != "not-applicable") {
      ++rejected;
    }
  }
  {
    // Only a synchronization that was applied to its end is verified contact.
    std::lock_guard<std::mutex> lock(mutex_);
    last_contact_at_ = now;
  }
  if (accepted_count != nullptr) *accepted_count = accepted;
  if (rejected_count != nullptr) *rejected_count = rejected;
  return Status::success();
}

Result<EffectivePolicy> SiteRuntime::activate(Timestamp now, std::size_t* receipts_recorded) {
  Result<EffectivePolicy> compiled;
  std::vector<ConflictRecord> conflicts;
  {
    std::unique_lock<std::mutex> lock(mutex_);
    compiled = compile_locked(now, lock);
    if (!compiled) return compiled;
    // The lock is held since the result was found current: what is committed here is the decision
    // about this state and no other.
    const Status activated = commit_locked(
        StoreRecordKind::BundleActivated,
        encode_generation_record(state_.applied_global_generation, state_.local_generation,
                                 last_contact_at_),
        now);
    if (!activated.ok()) return Result<EffectivePolicy>::failure(activated.error);

    for (const ConflictRecord& conflict : compiled->conflicts) {
      if (state_.conflicts.size() >= limits::kMaxConflictRecords) break;
      if (!validate_conflict(conflict).ok()) continue;
      const bool known = std::any_of(state_.conflicts.begin(), state_.conflicts.end(),
                                     [&](const ConflictRecord& existing) {
                                       return existing.id == conflict.id;
                                     });
      if (known) continue;
      const Status committed =
          commit_locked(StoreRecordKind::ConflictRecorded, encode_conflict_record(conflict), now);
      if (!committed.ok()) return Result<EffectivePolicy>::failure(committed.error);
      status_.conflicts = state_.conflicts.size();
      conflicts.push_back(conflict);
    }

    std::size_t recorded = 0;
    for (const Receipt& receipt : compiled->receipts) {
      if (state_.receipts.size() >= limits::kMaxReceiptsPerSite) break;
      const std::size_t before = state_.receipts.size();
      const Status receipt_status = append_receipt_locked(receipt, now);
      if (!receipt_status.ok()) return Result<EffectivePolicy>::failure(receipt_status.error);
      if (state_.receipts.size() != before) ++recorded;
    }
    status_.local_generation = state_.local_generation;
    status_.applied_global_generation = state_.applied_global_generation;
    if (receipts_recorded != nullptr) *receipts_recorded = recorded;
  }
  for (const ConflictRecord& conflict : conflicts) {
    emit(SiteEvent{SiteEventKind::ConflictRecorded, conflict.reason_code,
                   conflict.domain + "/" + conflict.subject + ": " + conflict.detail,
                   conflict.bundles.empty() ? PolicyBundleId{} : conflict.bundles.front(), OverrideId{},
                   compiled->global_generation, 1});
  }
  emit(SiteEvent{SiteEventKind::PolicyApplied, "applied", "effective policy activated", PolicyBundleId{},
                 OverrideId{}, compiled->global_generation, compiled->rules_applied});
  return compiled;
}

void SiteRuntime::set_partitioned_locked(bool partitioned) {
  if (status_.partitioned == partitioned) return;
  status_.partitioned = partitioned;
  ++policy_revision_;
}

Status SiteRuntime::connect(const std::string& host, std::uint16_t port) {
  auto socket = net::Socket::connect(host, port);
  if (!socket.ok()) {
    disconnect(socket.error.message);
    return Status::failure(socket.error);
  }
  auto fresh = std::make_shared<net::Socket>(std::move(*socket.value));
  std::shared_ptr<net::Socket> previous;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (stopping_) return Status::failure(ErrorCode::Cancelled, "runtime is stopping");
    previous = std::move(socket_);
    socket_ = std::move(fresh);
    status_.connected = true;
    // An open socket says nothing about who answers on it or what the federation published in the
    // meantime. The partition ends with the first synchronization over this connection.
    set_partitioned_locked(true);
  }
  if (previous != nullptr) (void)previous->shutdown_both();
  previous.reset();
  emit(SiteEvent{SiteEventKind::Connected, "connected", host + ":" + std::to_string(port), PolicyBundleId{},
                 OverrideId{}, Generation{}, 1});
  return Status::success();
}

Status SiteRuntime::sync_once(Timestamp now, std::size_t* accepted_count, std::size_t* rejected_count) {
  std::shared_ptr<net::Socket> socket;
  Epoch federation_epoch{};
  SyncResponseMessage response;
  std::string lost;
  Status status = exchange_sync(socket, federation_epoch, response, lost);
  if (!status.ok() && socket == nullptr) return status;
  if (!lost.empty()) {
    drop_connection(socket, lost);
    return status;
  }
  if (status.ok()) status = apply_sync(response, federation_epoch, now, accepted_count, rejected_count);
  std::lock_guard<std::mutex> lock(mutex_);
  // Another connection may have taken the place of this one in the meantime.
  if (socket_ == socket) set_partitioned_locked(!status.ok());
  return status;
}

// One handshake and one sync request with their answers. Requests and answers of two threads must
// not mix on one connection, so the exchange has a lock of its own. No callback runs under it: the
// reason for a lost connection is handed back and reported by the caller.
Status SiteRuntime::exchange_sync(std::shared_ptr<net::Socket>& socket, Epoch& federation_epoch,
                                  SyncResponseMessage& response, std::string& lost) {
  std::lock_guard<std::mutex> exchange(exchange_mutex_);
  HelloMessage hello;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (socket_ == nullptr) {
      return Status::failure(ErrorCode::NotConnected, "site is not connected to the federation");
    }
    socket = socket_;
    hello.federation = config_.federation;
    hello.member = config_.member;
    hello.site = config_.site;
    hello.site_epoch = store_->epoch();
    hello.local_generation = state_.local_generation;
    hello.applied_global_generation = state_.applied_global_generation;
    hello.runtime_version = config_.runtime_version;
    hello.capabilities = state_.capabilities;
  }
  const SequenceNumber request{1};
  const Status sent = socket->send_frame(encode_frame(make_envelope(MessageType::Hello, request, hello_to_json(hello))));
  if (!sent.ok()) {
    lost = "hello could not be sent";
    return sent;
  }
  auto welcome_frame = socket->receive_frame(limits::kMaxWireMessageBytes);
  if (!welcome_frame.ok()) {
    lost = "welcome was not received";
    return Status::failure(welcome_frame.error);
  }
  auto welcome_envelope = decode_answer(*welcome_frame, request, MessageType::Welcome,
                                        "federation did not answer with a welcome");
  // Nothing more is said to a peer that did not welcome this site, or welcomed it to another
  // federation: receipts reported to it would count as delivered.
  if (!welcome_envelope.ok()) {
    lost = "federation refused the handshake";
    return Status::failure(welcome_envelope.error);
  }
  auto welcome = welcome_from_json(welcome_envelope->body);
  if (!welcome) {
    lost = "welcome could not be read";
    return Status::failure(welcome.error);
  }
  if (welcome->federation != config_.federation) {
    lost = "federation identity does not match";
    return Status::failure(ErrorCode::Divergent, "federation identity does not match");
  }
  federation_epoch = welcome->authority_epoch;

  SyncRequestMessage request_message;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    request_message.applied_global_generation = state_.applied_global_generation;
  }
  const SequenceNumber sync_id{2};
  const Status sync_sent = socket->send_frame(
      encode_frame(make_envelope(MessageType::SyncRequest, sync_id, sync_request_to_json(request_message))));
  if (!sync_sent.ok()) {
    lost = "sync request could not be sent";
    return sync_sent;
  }
  auto response_frame = socket->receive_frame(limits::kMaxWireMessageBytes);
  if (!response_frame.ok()) {
    lost = "sync response was not received";
    return Status::failure(response_frame.error);
  }
  auto response_envelope = decode_answer(*response_frame, sync_id, MessageType::SyncResponse,
                                         "federation did not answer with a sync response");
  if (!response_envelope.ok()) return Status::failure(response_envelope.error);
  auto decoded = sync_response_from_json(response_envelope->body);
  if (!decoded) return Status::failure(decoded.error);
  response = std::move(*decoded.value);
  return Status::success();
}

Status SiteRuntime::report_receipts(Timestamp now, std::size_t* reported) {
  std::shared_ptr<net::Socket> socket;
  std::size_t acknowledged = 0;
  std::string lost;
  const Status status = exchange_receipts(now, socket, acknowledged, lost);
  if (acknowledged != 0) {
    emit(SiteEvent{SiteEventKind::ReceiptsReported, "reported", "receipts acknowledged", PolicyBundleId{},
                   OverrideId{}, Generation{}, acknowledged});
  }
  if (!lost.empty()) drop_connection(socket, lost);
  if (reported != nullptr) *reported = acknowledged;
  return status;
}

// Reports everything that waited when the call began, in messages the federation can read. The
// acknowledgement names only how many receipts of a message were recorded. Where that is not all of
// them, the message is asked again in halves until it is clear which ones are safe to drop:
// repeating is harmless, because the federation deduplicates by identity.
Status SiteRuntime::exchange_receipts(Timestamp now, std::shared_ptr<net::Socket>& socket,
                                      std::size_t& acknowledged, std::string& lost) {
  std::lock_guard<std::mutex> exchange(exchange_mutex_);
  std::vector<Receipt> waiting;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (socket_ == nullptr) {
      return Status::failure(ErrorCode::NotConnected, "site is not connected to the federation");
    }
    socket = socket_;
    waiting = pending_receipts_;
  }
  std::size_t empty_answers = 0;
  std::size_t next = 0;
  while (next < waiting.size()) {
    std::size_t end = next;
    std::size_t bytes = 0;
    while (end < waiting.size() && end - next < limits::kMaxPendingReceipts) {
      const std::size_t size = encode_receipt_record(waiting[end]).size() + 1;
      if (end != next && bytes + size > kMaxReportBytes) break;
      bytes += size;
      ++end;
    }
    std::vector<std::pair<std::size_t, std::size_t>> ranges{{next, end}};
    next = end;
    while (!ranges.empty()) {
      const std::size_t first = ranges.back().first;
      const std::size_t last = ranges.back().second;
      ranges.pop_back();
      ReceiptReportMessage report;
      report.receipts.assign(waiting.begin() + static_cast<std::ptrdiff_t>(first),
                             waiting.begin() + static_cast<std::ptrdiff_t>(last));
      report.replay = true;  // receipts are re-reported until acknowledged; the federation deduplicates
      const SequenceNumber id{3};
      const Status sent = socket->send_frame(
          encode_frame(make_envelope(MessageType::ReceiptReport, id, receipt_report_to_json(report))));
      if (!sent.ok()) {
        lost = "receipt report could not be sent";
        return sent;
      }
      auto ack_frame = socket->receive_frame(limits::kMaxWireMessageBytes);
      if (!ack_frame.ok()) {
        lost = "receipt acknowledgement was not received";
        return Status::failure(ack_frame.error);
      }
      auto ack_envelope =
          decode_answer(*ack_frame, id, MessageType::Ack, "federation did not acknowledge the receipts");
      if (!ack_envelope.ok()) return Status::failure(ack_envelope.error);
      auto ack = ack_from_json(ack_envelope->body);
      if (!ack) return Status::failure(ack.error);
      if (!ack->accepted) {
        return Status::failure(ErrorCode::Refused, "federation refused the receipts", ack->detail);
      }
      const std::size_t count = last - first;
      std::lock_guard<std::mutex> lock(mutex_);
      // Contact counts where the federation has identified itself on this connection.
      if (socket_ == socket && !status_.partitioned) last_contact_at_ = now;
      if (ack->request_id.value < count) {
        empty_answers = ack->request_id.value == 0 ? empty_answers + 1 : 0;
        // A federation that takes nothing at all, for example because it is full, is not asked
        // about every single receipt.
        if (empty_answers >= kMaxEmptyAnswers) return Status::success();
        if (count > 1) {
          const std::size_t middle = first + count / 2;
          ranges.emplace_back(middle, last);
          ranges.emplace_back(first, middle);
        }
        continue;
      }
      empty_answers = 0;
      std::set<ReceiptId> recorded;
      for (const Receipt& receipt : report.receipts) recorded.insert(receipt.id);
      pending_receipts_.erase(std::remove_if(pending_receipts_.begin(), pending_receipts_.end(),
                                             [&](const Receipt& receipt) {
                                               return recorded.count(receipt.id) != 0;
                                             }),
                              pending_receipts_.end());
      status_.pending_receipts = pending_receipts_.size();
      status_.reported_receipts += count;
      acknowledged += count;
    }
  }
  return Status::success();
}

void SiteRuntime::disconnect(const std::string& reason) { drop_connection(nullptr, reason); }

// Ends the connection a failed exchange used, or whichever there is when none is named. Two threads
// that find the same connection broken report it once, and neither ends the one that replaced it.
void SiteRuntime::drop_connection(const std::shared_ptr<net::Socket>& used, const std::string& reason) {
  bool was_connected = false;
  std::shared_ptr<net::Socket> socket;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (used != nullptr && socket_ != used) return;
    was_connected = status_.connected;
    status_.connected = false;
    set_partitioned_locked(true);
    socket = std::move(socket_);
    socket_.reset();
  }
  // Another thread may be waiting on this socket: ending both directions wakes it, and the socket
  // is closed when the last of them has let go of it.
  if (socket != nullptr) (void)socket->shutdown_both();
  socket.reset();
  if (was_connected || !reason.empty()) {
    emit(SiteEvent{SiteEventKind::Disconnected, "disconnected", reason, PolicyBundleId{}, OverrideId{},
                   Generation{}, 1});
  }
}

bool SiteRuntime::is_connected() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return status_.connected;
}

SiteStatus SiteRuntime::status() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return status_;
}

PersistedSiteState SiteRuntime::state() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return state_;
}

AuthorityLedger SiteRuntime::ledger() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return ledger_;
}

const StoreIdentity& SiteRuntime::identity() const { return store_->identity(); }
// ---------------------------------------------------------------------------------------
// FederationRuntime
// ---------------------------------------------------------------------------------------

namespace {

Generation highest_generation(const std::vector<PolicyBundle>& bundles) {
  Generation highest{};
  for (const PolicyBundle& bundle : bundles) {
    if (bundle.global_generation > highest) highest = bundle.global_generation;
  }
  return highest;
}

// A change the journal refused did not happen: the ledger goes back to what the durable state says,
// so an unsaved grant authorizes nothing and an unsaved revocation can be issued again.
void forget_unsaved_authority(AuthorityLedger& ledger, const PersistedSiteState& state, Timestamp now) {
  const Status restored = ledger.restore(state.grants, state.revocations, state.authority_epoch, now);
  (void)restored;
}

bool same_revocation(const RevocationRecord& held, RevocationRecord offered) {
  if (held.id != offered.id) return false;
  // The ledger fills in the epoch of a revocation that names none.
  if (offered.authority_epoch.value == 0) offered.authority_epoch = held.authority_epoch;
  auto digest = compute_revocation_digest(offered);
  return digest.ok() && *digest == held.digest;
}

// Encodes the answer to a sync request within the bounds the site reads it under. What does not fit
// is left out and the answer is marked incomplete: a frame the site cannot read would tell it nothing.
std::string encode_sync_answer(SyncResponseMessage response, SequenceNumber id, SequenceNumber reply_to) {
  for (;;) {
    Envelope envelope = make_envelope(MessageType::SyncResponse, id, sync_response_to_json(response));
    envelope.reply_to = reply_to;
    constexpr std::size_t kEnvelopeElements = 5;  // the envelope itself, v, type, id and reply_to
    if (envelope.body.node_count() + kEnvelopeElements <= limits::kMaxJsonElements &&
        response.grants.size() <= limits::kMaxGrantsPerFederation &&
        response.revocations.size() <= limits::kMaxRevocations) {
      std::string frame = encode_frame(envelope);
      if (frame.size() <= limits::kMaxWireMessageBytes) return frame;
    }
    response.complete = false;
    if (!response.bundles.empty()) {
      const std::size_t kept = response.bundles.size() / 2;
      response.bundles.erase(response.bundles.begin() + static_cast<std::ptrdiff_t>(kept),
                             response.bundles.end());
      continue;
    }
    response.grants.clear();
    response.revocations.clear();
    response.has_catalog = false;
    response.catalog = CapabilityCatalog{};
  }
}

}  // namespace

FederationRuntime::FederationRuntime() = default;

FederationRuntime::~FederationRuntime() {
  auto status = shutdown();
  (void)status;
}

Result<std::unique_ptr<FederationRuntime>> FederationRuntime::open(const FederationConfig& config) {
  if (config.federation.is_nil() || config.root_member.is_nil() || config.coordinator_site.is_nil()) {
    return Result<std::unique_ptr<FederationRuntime>>::failure(
        ErrorCode::InvalidArgument,
        "federation configuration needs federation, root member and coordinator site identities");
  }
  if (!net::is_valid_host(config.bind_address)) {
    return Result<std::unique_ptr<FederationRuntime>>::failure(ErrorCode::InvalidArgument,
                                                               "invalid bind address",
                                                               config.bind_address);
  }
  StoreOpenOptions options;
  options.directory = config.store_directory;
  options.identity.federation = config.federation;
  options.identity.member = config.root_member;
  options.identity.site = config.coordinator_site;
  options.identity.created_at = Timestamp{platform::system_now_millis()};
  // A chosen seed decides the identity of a new store. The default must not: every store would carry
  // the same identity, and a file of one would pass for a file of the other.
  if (config.id_seed != FederationConfig{}.id_seed) {
    IdGenerator generator(config.id_seed);
    options.identity.id.value = generator.next();
  }
  auto store = DurableStore::open(options);
  if (!store.ok()) return Result<std::unique_ptr<FederationRuntime>>::failure(store.error);

  auto runtime = std::unique_ptr<FederationRuntime>(new FederationRuntime());
  runtime->config_ = config;
  runtime->store_ = std::make_unique<DurableStore>(std::move(*store.value));
  if (runtime->store_->identity().federation != config.federation) {
    // The persisted identity wins: serving this journal under another name would hand the policy of
    // one federation to the sites of another.
    return Result<std::unique_ptr<FederationRuntime>>::failure(
        ErrorCode::Divergent, "the store belongs to another federation",
        runtime->store_->identity().federation.to_string());
  }
  // What a compaction moved into the snapshot is state as much as the records that follow it.
  auto replayed = recover_site_state(*runtime->store_);
  if (!replayed) return Result<std::unique_ptr<FederationRuntime>>::failure(replayed.error);
  runtime->state_ = std::move(*replayed.value);
  runtime->state_.identity = runtime->store_->identity();
  runtime->ledger_.set_federation(config.federation);
  runtime->ledger_.set_root_member(config.root_member);
  const Timestamp now{platform::system_now_millis()};
  const Status restored = runtime->ledger_.restore(runtime->state_.grants, runtime->state_.revocations,
                                                   runtime->state_.authority_epoch, now);
  if (!restored.ok()) return Result<std::unique_ptr<FederationRuntime>>::failure(restored.error);
  if (runtime->state_.has_catalog) runtime->catalog_ = runtime->state_.catalog;

  auto listener = net::Socket::listen(config.bind_address, config.port);
  if (!listener.ok()) return Result<std::unique_ptr<FederationRuntime>>::failure(listener.error);
  runtime->listener_ = std::make_unique<net::Socket>(std::move(*listener.value));
  runtime->status_.listening = true;
  runtime->status_.global_generation = highest_generation(runtime->state_.accepted_bundles);
  runtime->status_.published_bundles = runtime->state_.accepted_bundles.size();
  runtime->status_.grants = runtime->state_.grants.size();
  runtime->status_.revocations = runtime->state_.revocations.size();
  runtime->status_.collected_receipts = runtime->state_.receipts.size();
  runtime->status_.catalog_generation = runtime->catalog_.generation.value;
  runtime->status_.authority_epoch = runtime->ledger_.epoch();
  return Result<std::unique_ptr<FederationRuntime>>::success(std::move(runtime));
}

Status FederationRuntime::append_record_locked(StoreRecordKind kind, std::string payload, Timestamp now) {
  StoreRecord record;
  record.kind = kind;
  record.payload = payload;
  record.payload_digest = Sha256::hash(payload);
  // The record is read back before it is written. One record that replay refuses would close the
  // whole store at the next start, and refusing it here leaves no trace.
  {
    PersistedSiteState trial;
    trial.identity = state_.identity;
    record.sequence = SequenceNumber{1};
    bool readable = false;
    const Status trial_status = apply_record(trial, record, readable);
    if (!trial_status.ok()) {
      auto parsed = JsonValue::parse(payload);
      return parsed.ok() ? trial_status : Status::failure(parsed.error);
    }
  }
  const Status appended = store_->append(kind, std::move(payload), now);
  if (!appended.ok()) return appended;
  record.writer_epoch = store_->epoch();
  record.sequence = store_->last_sequence();
  bool applied = false;
  return apply_record(state_, record, applied);
}

// Journals a grant the ledger accepted, as the ledger holds it: the ledger seals a grant that came
// without a digest and fills in the epoch, and only that form can be read back.
Status FederationRuntime::persist_grant_locked(GrantId id, Timestamp now) {
  for (const AuthorityGrant& existing : state_.grants) {
    // Re-applying the same delegation is a no-op instead of another journal record.
    if (existing.id == id) return Status::success();
  }
  const AuthorityGrant* stored = ledger_.find_grant(id);
  if (stored == nullptr) return Status::failure(ErrorCode::Internal, "the ledger lost a grant", id.to_string());
  const Status persisted = append_record_locked(StoreRecordKind::AuthorityGrantAdded,
                                                encode_grant_record(*stored), now);
  if (!persisted.ok()) {
    forget_unsaved_authority(ledger_, state_, now);
    return persisted;
  }
  status_.grants = state_.grants.size();
  status_.authority_epoch = ledger_.epoch();
  return Status::success();
}

Status FederationRuntime::add_root_grant(const AuthorityGrant& grant, Timestamp now) {
  std::lock_guard<std::mutex> lock(mutex_);
  const Status status = ledger_.add_root_grant(grant, now);
  if (!status.ok()) return status;
  return persist_grant_locked(grant.id, now);
}

Status FederationRuntime::add_grant(const AuthorityGrant& grant, Timestamp now,
                                    const MembershipBinding* membership) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (state_.grants.size() >= limits::kMaxGrantsPerFederation && ledger_.find_grant(grant.id) == nullptr) {
    // A site refuses a sync that carries more grants than this, so it could never sync again.
    return Status::failure(ErrorCode::TooLarge, "federation holds too many grants");
  }
  const Status status = ledger_.add_grant(grant, now, membership);
  if (!status.ok()) return status;
  return persist_grant_locked(grant.id, now);
}

Status FederationRuntime::set_membership(MembershipBinding membership) {
  const Status validity = validate_membership_binding(membership);
  if (!validity.ok()) return validity;
  std::lock_guard<std::mutex> lock(mutex_);
  membership_ = std::move(membership);
  return Status::success();
}

Status FederationRuntime::set_catalog(const CapabilityCatalog& catalog, Timestamp now) {
  const Status validity = validate_capability_catalog(catalog);
  if (!validity.ok()) return validity;
  std::lock_guard<std::mutex> lock(mutex_);
  if (state_.has_catalog && state_.catalog.generation == catalog.generation &&
      state_.catalog.capabilities == catalog.capabilities) {
    // Re-declaring the same catalog is a no-op instead of another journal record.
    return Status::success();
  }
  const Status persisted = append_record_locked(StoreRecordKind::CapabilityCatalogUpdated,
                                                encode_catalog_record(catalog), now);
  if (!persisted.ok()) return persisted;
  catalog_ = catalog;
  status_.catalog_generation = catalog.generation.value;
  return Status::success();
}

Status FederationRuntime::publish_bundle(PolicyBundle bundle, Timestamp now, std::string* reason_code) {
  if (bundle.federation.is_nil()) bundle.federation = config_.federation;
  if (bundle.federation != config_.federation) {
    set_reason(reason_code, "wrong-federation");
    return Status::failure(ErrorCode::InvalidArgument, "bundle belongs to another federation");
  }
  // The order rules and scope targets were written in is not content: stored bundles are normalized,
  // and the comparisons below need the same form.
  normalize_bundle(bundle);
  std::lock_guard<std::mutex> lock(mutex_);
  // Re-applying the same plan must not publish the same bundle twice: identity plus content
  // decides, so an unchanged publication is a no-op and a changed one is refused rather than
  // silently re-versioned. The no-op comes first: it publishes nothing, so it needs no authority,
  // and the publisher's grant may have been revoked since.
  const PolicyBundle* published = nullptr;
  for (const PolicyBundle& existing : state_.accepted_bundles) {
    if (existing.id == bundle.id) {
      published = &existing;
      break;
    }
  }
  if (published != nullptr) {
    auto content = compute_bundle_content_digest(bundle);
    if (!content) return Status::failure(content.error);
    auto existing_content = compute_bundle_content_digest(*published);
    if (!existing_content) return Status::failure(existing_content.error);
    if (*existing_content == *content) {
      set_reason(reason_code, "already-published");
      return Status::success();
    }
  }
  if (state_.accepted_bundles.size() >= limits::kMaxBundlesPerFederation) {
    return Status::failure(ErrorCode::TooLarge, "federation holds too many published bundles");
  }
  // Rights are checked per rule class, because publishing binding policy is a different right
  // from publishing a default, and per conflict domain, because a grant names the domains it covers.
  std::vector<std::string> mandatory_domains;
  std::vector<std::string> other_domains;
  for (const Rule& rule : bundle.rules) {
    std::vector<std::string>& domains =
        rule.rule_class == RuleClass::Mandatory ? mandatory_domains : other_domains;
    if (std::find(domains.begin(), domains.end(), rule.domain) == domains.end()) {
      domains.push_back(rule.domain);
    }
  }
  // An empty bundle still needs an explicit right to publish.
  if (bundle.rules.empty()) other_domains.emplace_back();
  for (const std::string& domain : mandatory_domains) {
    const AuthorityDecision decision = ledger_.evaluate(bundle.issuer_member,
                                                        AuthorityAction::PublishMandatory, bundle.scope,
                                                        domain, now, &membership_);
    if (!decision.granted()) {
      set_reason(reason_code, std::string("publish-mandatory:") + authority_outcome_name(decision.outcome));
      return Status::failure(ErrorCode::Unauthorized, "issuer holds no mandatory publication authority",
                             decision.detail);
    }
  }
  for (const std::string& domain : other_domains) {
    const AuthorityDecision decision = ledger_.evaluate(bundle.issuer_member,
                                                        AuthorityAction::PublishPolicy, bundle.scope,
                                                        domain, now, &membership_);
    if (!decision.granted()) {
      set_reason(reason_code, std::string("publish-policy:") + authority_outcome_name(decision.outcome));
      return Status::failure(ErrorCode::Unauthorized, "issuer holds no publication authority",
                             decision.detail);
    }
  }
  if (published != nullptr) {
    set_reason(reason_code, "divergent-content");
    return Status::failure(ErrorCode::Divergent,
                           "the same bundle identity was published with different content",
                           bundle.id.to_string());
  }

  // Generations are per publisher and scope: a publisher cannot skip ahead of its own history and
  // cannot reuse a generation it already published.
  Generation next{1};
  for (const PolicyBundle& existing : state_.accepted_bundles) {
    if (existing.issuer_member != bundle.issuer_member) continue;
    if (!(existing.scope == bundle.scope)) continue;
    auto following = existing.global_generation.next();
    if (!following) return Status::failure(following.error);
    if (*following > next) next = *following;
  }
  bundle.global_generation = next;
  const Status sealed = seal_bundle(bundle);
  if (!sealed.ok()) return sealed;
  const Status verified = verify_bundle(bundle);
  if (!verified.ok()) return verified;
  const Status persisted = append_record_locked(StoreRecordKind::BundleAccepted,
                                                encode_bundle_record(bundle), now);
  if (!persisted.ok()) return persisted;
  status_.published_bundles = state_.accepted_bundles.size();
  if (bundle.global_generation > status_.global_generation) {
    status_.global_generation = bundle.global_generation;
  }
  set_reason(reason_code, "published");
  return Status::success();
}

Status FederationRuntime::revoke(RevocationRecord record, Timestamp now,
                                 const MembershipBinding* membership) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (record.federation.is_nil()) record.federation = config_.federation;
  for (const RevocationRecord& existing : state_.revocations) {
    // Re-applying the same plan: this revocation is in force already and is not applied twice.
    if (same_revocation(existing, record)) return Status::success();
  }
  if (state_.revocations.size() >= limits::kMaxRevocations) {
    return Status::failure(ErrorCode::TooLarge, "federation holds too many revocations");
  }
  const Status covered = revocation_is_covered_locked(record, membership != nullptr ? membership : &membership_);
  if (!covered.ok()) return covered;
  const Status status = ledger_.add_revocation(record, now, membership);
  if (!status.ok()) return status;
  // Journaled as the ledger holds it: sealed, and with the epoch it was issued under.
  const Status persisted = append_record_locked(StoreRecordKind::RevocationApplied,
                                                encode_revocation_record(ledger_.revocations().back()), now);
  if (!persisted.ok()) {
    forget_unsaved_authority(ledger_, state_, now);
    return persisted;
  }
  status_.revocations = state_.revocations.size();
  return Status::success();
}

// A delegated right to revoke reaches as far as its grant. The ledger checks that for grants; what a
// bundle or a rule addresses is known only here, where the published bundles are.
Status FederationRuntime::revocation_is_covered_locked(const RevocationRecord& record,
                                                       const MembershipBinding* membership) const {
  if (record.authority.is_nil() || record.target == RevocationTarget::Grant) return Status::success();
  const AuthorityGrant* authority = ledger_.find_grant(record.authority);
  if (authority == nullptr || authority->action != AuthorityAction::Revoke ||
      authority->grantee != record.actor_member) {
    return Status::success();  // refused by the ledger, with the reason that applies
  }
  for (const PolicyBundle& bundle : state_.accepted_bundles) {
    const bool whole_bundle = record.target == RevocationTarget::Bundle;
    if (whole_bundle && bundle.id.value != record.target_id) continue;
    bool covered = !whole_bundle || scope_contains_scope(authority->scope, bundle.scope, membership);
    for (const Rule& rule : bundle.rules) {
      if (!whole_bundle && rule.id.value != record.target_id) continue;
      if (!whole_bundle && !scope_contains_scope(authority->scope, rule.scope, membership)) covered = false;
      if (!authority->covers_domain(rule.domain)) covered = false;
    }
    if (!covered) {
      return Status::failure(ErrorCode::Forbidden, "revocation authority does not cover the target scope",
                             bundle.id.to_string());
    }
  }
  return Status::success();
}

SyncResponseMessage FederationRuntime::build_sync_response_locked(const SyncRequestMessage& request) const {
  SyncResponseMessage response;
  response.current_generation = highest_generation(state_.accepted_bundles);
  // A coordinator that was never given a catalog has nothing to tell: an empty catalog would turn
  // "not yet told" into "unsupported" at the site.
  response.has_catalog = state_.has_catalog;
  response.catalog = catalog_;
  response.revocations = state_.revocations;
  response.grants = state_.grants;
  // Generations count per publisher and scope, so a smaller generation is not an older bundle and
  // the applied generation alone cannot say what the site lacks. What it does say: the site holds a
  // bundle of that generation, and with it everything published before the first such bundle. All
  // that follows is offered, and what the site holds already it recognises by identity. A
  // generation this journal does not know says nothing, so everything is offered.
  std::size_t first = 0;
  if (!request.applied_global_generation.is_nil()) {
    for (std::size_t i = 0; i < state_.accepted_bundles.size(); ++i) {
      if (state_.accepted_bundles[i].global_generation == request.applied_global_generation) {
        first = i + 1;
        break;
      }
    }
  }
  std::size_t sent = 0;
  for (std::size_t i = first; i < state_.accepted_bundles.size(); ++i) {
    const PolicyBundle& bundle = state_.accepted_bundles[i];
    if (sent >= limits::kMaxReconnectSyncRules) {
      // The answer is marked incomplete rather than silently truncated, so the site can tell the
      // difference between "nothing new" and "more to come".
      response.complete = false;
      break;
    }
    response.bundles.push_back(bundle);
    ++sent;
  }
  return response;
}

Status FederationRuntime::handle_session(net::Socket& socket, Timestamp now) {
  SequenceNumber reply_id{1};
  // The reason the handshake was refused for, while it stands refused.
  std::string refusal;
  // Every answer names the request it answers. An answer that cannot be delivered means that the
  // peer is gone, which ends the session like any other closed peer and is not an error.
  const auto answer = [&](MessageType type, SequenceNumber request, JsonValue body) {
    Envelope envelope = make_envelope(type, reply_id, std::move(body));
    envelope.reply_to = request;
    return socket.send_frame(encode_frame(envelope)).ok();
  };
  const auto refuse = [&](SequenceNumber request, const std::string& code, const std::string& detail) {
    ErrorMessage error;
    error.code = code;
    error.detail = detail;
    error.request_id = request;
    return answer(MessageType::ErrorReport, request, error_to_json(error));
  };
  while (!stopping_) {
    auto frame = socket.receive_frame(limits::kMaxWireMessageBytes);
    if (!frame.ok()) {
      // A closed peer is the normal end of a session and is not an error.
      return Status::success();
    }
    auto envelope = decode_frame(*frame);
    if (!envelope.ok()) {
      if (!refuse(SequenceNumber{}, error_code_name(envelope.error.code), envelope.error.message)) {
        return Status::success();
      }
      continue;
    }
    const bool is_request = envelope->type == MessageType::SyncRequest ||
                            envelope->type == MessageType::ReceiptReport ||
                            envelope->type == MessageType::OverrideReport;
    if (is_request && !refusal.empty()) {
      // A refused handshake stays refused: nothing of this federation is handed to that peer, and
      // nothing it reports is recorded here, until a handshake is accepted.
      if (!refuse(envelope->id, refusal, "the handshake of this session was refused")) {
        return Status::success();
      }
      continue;
    }
    switch (envelope->type) {
      case MessageType::Hello: {
        auto hello = hello_from_json(envelope->body);
        if (!hello) {
          refusal = error_code_name(hello.error.code);
          if (!refuse(envelope->id, refusal, hello.error.message)) return Status::success();
          break;
        }
        if (hello->federation != config_.federation) {
          refusal = "wrong-federation";
          if (!refuse(envelope->id, refusal, "hello names a different federation")) {
            return Status::success();
          }
          break;
        }
        refusal.clear();
        WelcomeMessage welcome;
        {
          std::lock_guard<std::mutex> lock(mutex_);
          welcome.federation = config_.federation;
          welcome.authority_epoch = ledger_.epoch();
          welcome.global_generation = highest_generation(state_.accepted_bundles);
          welcome.session = reply_id;
          welcome.has_catalog = state_.has_catalog;
          welcome.catalog = catalog_;
        }
        // The handshake answers the handshake. Policy always travels in reply to an explicit sync
        // request, so a site never has to guess how many frames to expect.
        if (!answer(MessageType::Welcome, envelope->id, welcome_to_json(welcome))) return Status::success();
        break;
      }
      case MessageType::SyncRequest: {
        auto request = sync_request_from_json(envelope->body);
        if (!request) {
          if (!refuse(envelope->id, error_code_name(request.error.code), request.error.message)) {
            return Status::success();
          }
          break;
        }
        SyncResponseMessage response;
        {
          std::lock_guard<std::mutex> lock(mutex_);
          response = build_sync_response_locked(*request);
        }
        if (!socket.send_frame(encode_sync_answer(std::move(response), reply_id, envelope->id)).ok()) {
          return Status::success();
        }
        break;
      }
      case MessageType::ReceiptReport: {
        auto report = receipt_report_from_json(envelope->body);
        if (!report) {
          if (!refuse(envelope->id, error_code_name(report.error.code), report.error.message)) {
            return Status::success();
          }
          break;
        }
        // The site drops as many receipts from the front of its report as the answer counts, so
        // the count ends at the first receipt that was not recorded. What follows it is recorded
        // all the same and is recognised when it is reported again.
        std::size_t recorded = 0;
        bool unbroken = true;
        {
          std::lock_guard<std::mutex> lock(mutex_);
          for (const Receipt& receipt : report->receipts) {
            bool present = false;
            const Status status = record_receipt_locked(receipt, now, &present);
            if (!status.ok()) return status;
            if (!present) unbroken = false;
            if (unbroken) ++recorded;
          }
        }
        AckMessage ack;
        ack.request_id = SequenceNumber{recorded};
        ack.reason_code = "receipts-recorded";
        ack.detail = "receipts accepted and journaled";
        ack.accepted = true;
        if (!socket.send_frame(encode_frame(make_ack(reply_id, envelope->id, ack))).ok()) {
          return Status::success();
        }
        break;
      }
      case MessageType::OverrideReport: {
        auto report = override_report_from_json(envelope->body);
        if (!report) {
          if (!refuse(envelope->id, error_code_name(report.error.code), report.error.message)) {
            return Status::success();
          }
          break;
        }
        Receipt receipt;
        receipt.federation = report->override_record.federation;
        receipt.member = report->override_record.member;
        receipt.site = report->override_record.site;
        receipt.bundle = report->override_record.target_bundle;
        receipt.global_generation = report->override_record.target_bundle_generation;
        receipt.local_generation = report->override_record.local_generation;
        receipt.kind = ReceiptKind::Overridden;
        receipt.reason_code = report->outcome_code.empty() ? "override-reported" : report->outcome_code;
        receipt.detail = report->outcome_detail;
        receipt.rule = report->override_record.target_rule;
        receipt.rule_digest = report->override_record.target_rule_digest;
        receipt.bundle_digest = report->override_record.target_bundle_digest;
        receipt.override_id = report->override_record.id;
        receipt.at = report->override_record.created_at;
        bool present = false;
        {
          std::lock_guard<std::mutex> lock(mutex_);
          const Status status = record_receipt_locked(receipt, now, &present);
          if (!status.ok()) return status;
        }
        AckMessage ack;
        ack.request_id = envelope->id;
        ack.reason_code = present ? "override-recorded" : "override-not-recorded";
        ack.detail = present ? "override report journaled" : "override report refused, nothing was journaled";
        ack.accepted = present;
        if (!socket.send_frame(encode_frame(make_ack(reply_id, envelope->id, ack))).ok()) {
          return Status::success();
        }
        break;
      }
      case MessageType::Shutdown: {
        return Status::success();
      }
      case MessageType::ErrorReport:
      case MessageType::Ack:
      case MessageType::Welcome:
      case MessageType::SyncResponse:
      case MessageType::PolicyUpdate: {
        // Peers do not send these to the coordinator; ignoring them is safer than guessing.
        break;
      }
    }
  }
  return Status::success();
}

// Records one reported receipt. `present` says whether the journal holds it afterwards; a receipt
// that is refused is counted and leaves nothing behind. Only a failed append is a failure.
Status FederationRuntime::record_receipt_locked(const Receipt& receipt, Timestamp now, bool* present) {
  *present = false;
  // Receipt identities are derived from the decision itself. One that is not would be a second,
  // contradictory receipt for a decision, or would pass for another one that is recorded already.
  Receipt stored = receipt;
  const ReceiptId derived = derive_receipt_id(receipt);
  if (stored.id.is_nil()) stored.id = derived;
  if (!validate_receipt(stored).ok() || stored.federation != config_.federation || stored.id != derived) {
    ++status_.rejected_receipts;
    return Status::success();
  }
  for (const Receipt& existing : state_.receipts) {
    if (existing.id == stored.id) {
      // Already recorded: deduplication by receipt identity is what makes re-reporting after a
      // partition safe.
      *present = true;
      return Status::success();
    }
  }
  if (state_.receipts.size() >= limits::kMaxReceiptsPerSite) {
    ++status_.rejected_receipts;
    return Status::success();
  }
  stored.sequence = state_.next_receipt_sequence;
  const Status sealed = seal_receipt(stored);
  if (!sealed.ok()) return sealed;
  const Status appended = append_record_locked(StoreRecordKind::ReceiptAppended,
                                               encode_receipt_record(stored), now);
  if (!appended.ok()) return appended;
  status_.collected_receipts = state_.receipts.size();
  *present = true;
  return Status::success();
}

Status FederationRuntime::serve_once(Timestamp now) {
  if (listener_ == nullptr) {
    return Status::failure(ErrorCode::InvalidState, "federation is not listening");
  }
  auto accepted = listener_->accept();
  if (!accepted.ok()) {
    if (stopping_) return Status::failure(ErrorCode::Cancelled, "federation is stopping");
    return Status::failure(accepted.error);
  }
  net::Socket session = std::move(*accepted.value);
  {
    std::lock_guard<std::mutex> lock(session_mutex_);
    if (stopping_) {
      return Status::failure(ErrorCode::Cancelled, "federation is stopping");
    }
    active_session_ = &session;
  }
  const Status status = handle_session(session, now);
  {
    std::lock_guard<std::mutex> lock(session_mutex_);
    active_session_ = nullptr;
  }
  session.close();
  {
    std::lock_guard<std::mutex> lock(mutex_);
    ++status_.sessions;
  }
  return status;
}

void FederationRuntime::stop() {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    stopping_ = true;
    status_.stopping = true;
    status_.listening = false;
  }
  std::lock_guard<std::mutex> lock(session_mutex_);
  // Closing the listener is what unblocks a pending accept; no clock or watchdog is involved.
  if (listener_ != nullptr) listener_->close();
  // A session in progress is ended the same way: its read may be waiting on a peer that stays
  // connected and silent, and serve_once() would not return until that peer spoke or left.
  if (active_session_ != nullptr) (void)active_session_->shutdown_both();
}

Status FederationRuntime::shutdown() {
  stop();
  if (store_ != nullptr) {
    const Status status = store_->close();
    if (!status.ok()) return status;
  }
  return Status::success();
}

FederationStatus FederationRuntime::status() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return status_;
}

std::vector<PolicyBundle> FederationRuntime::bundles() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return state_.accepted_bundles;
}

AuthorityLedger FederationRuntime::ledger() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return ledger_;
}

std::vector<Receipt> FederationRuntime::collected_receipts() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return state_.receipts;
}

CapabilityCatalog FederationRuntime::catalog() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return catalog_;
}

std::uint16_t FederationRuntime::port() const {
  return listener_ != nullptr ? listener_->local_port() : 0;
}

}  // namespace gpf
