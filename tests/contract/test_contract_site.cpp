// The site runtime: what it keeps over a restart, what it takes from a federation and what it
// refuses, when it counts as being in contact, and what two threads may do with it at once.

#include "site_kit.hpp"
#include "test_support.hpp"

#include <atomic>
#include <chrono>
#include <future>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace gpf;
using namespace gpf_test;
using namespace gpf_site_kit;

GPF_TEST(site, a_restart_during_a_partition_forgets_no_revocation_and_no_delegation) {
  World world("site-restart");
  const AuthorityGrant override_right =
      make_grant(world.ids, world.federation, world.root, world.member, world.root_grant.id,
                 AuthorityAction::OverridePolicy, RuleScope::for_members({world.member}));
  world.grants.push_back(override_right);
  const PolicyBundle bundle = world.limit(120);
  {
    auto site = world.open();
    REQUIRE(site.ok());
    std::size_t accepted = 0;
    std::size_t rejected = 0;
    const RevocationRecord revocation = world.revoke(RevocationTarget::Bundle, bundle.id.value, 1);
    REQUIRE((*site)->ingest_sync(world.sync({bundle}, {revocation}), wall_clock(), &accepted, &rejected).ok());
    CHECK_EQ(accepted, std::size_t{1});
    auto before = (*site)->compile_effective_policy(wall_clock());
    REQUIRE(before.ok());
    REQUIRE(before->find("power", "max_kw") != nullptr);
    CHECK(before->find("power", "max_kw")->state == EntryState::Revoked);
  }
  auto site = world.open();
  REQUIRE(site.ok());
  auto after = (*site)->compile_effective_policy(wall_clock());
  REQUIRE(after.ok());
  REQUIRE(after->find("power", "max_kw") != nullptr);
  CHECK(after->find("power", "max_kw")->state == EntryState::Revoked);
  const AuthorityLedger ledger = (*site)->ledger();
  CHECK_EQ(ledger.revocations().size(), std::size_t{1});
  CHECK(ledger.evaluate(world.member, AuthorityAction::OverridePolicy, RuleScope::for_sites({world.site}),
                        "power", wall_clock(), &world.membership)
            .granted());
}

GPF_TEST(site, the_store_of_another_site_is_refused_and_its_owner_keeps_writing) {
  World world("site-foreign");
  auto owner = world.open();
  REQUIRE(owner.ok());
  SiteConfig stranger = world.config();
  stranger.member = make_member(world.ids);
  stranger.site = make_site(world.ids);
  {
    auto taken = SiteRuntime::open(stranger);
    CHECK(!taken.ok());
    if (!taken.ok()) CHECK(taken.error.code == ErrorCode::Divergent);
  }
  CHECK((*owner)->record_receipt(world.receipt("still the owner")).ok());
}

GPF_TEST(site, a_compacted_store_opens_with_everything_it_held) {
  World world("site-compacted");
  const PolicyBundle bundle = world.limit(120);
  {
    auto site = world.open();
    REQUIRE(site.ok());
    REQUIRE((*site)->ingest_sync(world.sync({bundle}), wall_clock(), nullptr, nullptr).ok());
    const PersistedSiteState state = (*site)->state();
    REQUIRE((*site)->shutdown().ok());
    StoreOpenOptions options;
    options.directory = world.store();
    auto store = DurableStore::open(options);
    REQUIRE(store.ok());
    REQUIRE(store->compact(site_state_to_json(state).dump(true), wall_clock()).ok());
  }
  auto site = world.open();
  REQUIRE(site.ok());
  CHECK_EQ((*site)->status().accepted_bundles, std::size_t{1});
  CHECK_EQ((*site)->status().receipts, std::size_t{1});
  CHECK((*site)->record_receipt(world.receipt("after the compaction")).ok());
}

GPF_TEST(site, two_sites_with_the_default_seed_have_stores_of_their_own) {
  World first("site-store-id-a", 1);
  World second("site-store-id-b", 2);
  auto one = first.open();
  auto two = second.open();
  REQUIRE(one.ok());
  REQUIRE(two.ok());
  CHECK((*one)->identity().id.to_string() != (*two)->identity().id.to_string());
}

GPF_TEST(site, a_record_its_own_reader_refuses_never_reaches_the_store) {
  World world("site-unreadable");
  {
    auto site = world.open();
    REQUIRE(site.ok());
    Receipt nameless = world.receipt("a receipt without a reason");
    nameless.reason_code.clear();
    CHECK(!(*site)->record_receipt(nameless).ok());
    CHECK((*site)->record_receipt(world.receipt("the next one is written")).ok());
    CHECK_EQ((*site)->status().receipts, std::size_t{1});
  }
  auto site = world.open();
  REQUIRE(site.ok());
  CHECK_EQ((*site)->status().receipts, std::size_t{1});
}

GPF_TEST(site, a_reordered_revocation_refuses_the_sync_before_anything_is_written) {
  World world("site-reordered");
  const PolicyBundle first = world.limit(120);
  const PolicyBundle second = world.limit(110, Generation{2});
  const RevocationRecord known = world.revoke(RevocationTarget::Bundle, first.id.value, 1);
  const RevocationRecord clash = world.revoke(RevocationTarget::Bundle, second.id.value, 1);
  {
    auto site = world.open();
    REQUIRE(site.ok());
    REQUIRE((*site)->ingest_sync(world.sync({first}, {known}), wall_clock(), nullptr, nullptr).ok());
    const SequenceNumber before = (*site)->state().applied_sequence;
    const Status refused =
        (*site)->ingest_sync(world.sync({second}, {known, clash}), wall_clock(), nullptr, nullptr);
    CHECK(!refused.ok());
    CHECK(refused.error.code == ErrorCode::Reordered);
    CHECK_EQ((*site)->state().applied_sequence.value, before.value);
    CHECK((*site)->record_receipt(world.receipt("the site goes on")).ok());
  }
  auto site = world.open();
  REQUIRE(site.ok());
  CHECK_EQ((*site)->state().revocations.size(), std::size_t{1});
  CHECK_EQ((*site)->status().accepted_bundles, std::size_t{1});
}

GPF_TEST(site, a_known_grant_with_other_content_refuses_the_sync) {
  World world("site-divergent-grant");
  auto site = world.open();
  REQUIRE(site.ok());
  REQUIRE((*site)->ingest_sync(world.sync({}), wall_clock(), nullptr, nullptr).ok());
  SyncResponseMessage changed = world.sync({world.limit(120)});
  changed.grants.back().justification = "the same identity, another text";
  REQUIRE(seal_grant(changed.grants.back()).ok());
  const Status refused = (*site)->ingest_sync(changed, wall_clock(), nullptr, nullptr);
  CHECK(!refused.ok());
  CHECK(refused.error.code == ErrorCode::Divergent);
  CHECK_EQ((*site)->status().accepted_bundles, std::size_t{0});
}

GPF_TEST(site, authority_of_another_federation_is_not_taken) {
  World world("site-foreign-grant");
  World elsewhere("site-foreign-grant-source", 77);
  auto site = world.open();
  REQUIRE(site.ok());
  SyncResponseMessage mixed = world.sync({});
  mixed.revocations.push_back(elsewhere.revoke(RevocationTarget::Grant, world.root_grant.id.value, 1));
  CHECK(!(*site)->ingest_sync(mixed, wall_clock(), nullptr, nullptr).ok());
  CHECK((*site)->state().revocations.empty());
  CHECK(!(*site)->ingest_sync(elsewhere.sync({}), wall_clock(), nullptr, nullptr).ok());
  CHECK((*site)->state().grants.empty());
}

GPF_TEST(site, a_partial_sync_changes_nothing) {
  World world("site-partial");
  auto site = world.open();
  REQUIRE(site.ok());
  SyncResponseMessage partial = world.sync({world.limit(120)});
  partial.complete = false;
  const Status refused = (*site)->ingest_sync(partial, wall_clock(), nullptr, nullptr);
  CHECK(!refused.ok());
  CHECK_EQ((*site)->status().accepted_bundles, std::size_t{0});
  CHECK((*site)->state().grants.empty());
}

GPF_TEST(site, a_crash_between_two_records_leaves_no_grant_without_its_revocation) {
  World world("site-order");
  const GrantId revoked = world.grants.back().id;
  {
    auto site = world.open();
    REQUIRE(site.ok());
    const RevocationRecord revocation = world.revoke(RevocationTarget::Grant, revoked.value, 1);
    REQUIRE((*site)->ingest_sync(world.sync({}, {revocation}), wall_clock(), nullptr, nullptr).ok());
    REQUIRE((*site)->shutdown().ok());
  }
  StoreOpenOptions options;
  options.directory = world.store();
  auto store = DurableStore::open(options);
  REQUIRE(store.ok());
  bool revocation_seen = false;
  for (const StoreRecord& record : store->records()) {
    if (record.kind == StoreRecordKind::RevocationApplied) revocation_seen = true;
    if (record.kind == StoreRecordKind::AuthorityGrantAdded &&
        record.payload.find(revoked.to_string()) != std::string::npos) {
      CHECK(revocation_seen);
    }
  }
  CHECK(revocation_seen);
}

GPF_TEST(site, a_repeated_delivery_counts_nothing_and_contradicts_nothing) {
  World world("site-repeated");
  const PolicyBundle bundle = world.limit(120);
  auto site = world.open();
  REQUIRE(site.ok());
  std::size_t accepted = 0;
  std::size_t rejected = 0;
  REQUIRE((*site)->ingest_sync(world.sync({bundle}), wall_clock(), &accepted, &rejected).ok());
  CHECK_EQ(accepted, std::size_t{1});
  REQUIRE((*site)->ingest_sync(world.sync({bundle}), wall_clock(), &accepted, &rejected).ok());
  CHECK_EQ(accepted, std::size_t{0});
  CHECK_EQ(rejected, std::size_t{0});
  // The publisher loses its right afterwards. What was accepted under it stays accepted.
  const RevocationRecord revocation = world.revoke(RevocationTarget::Grant, world.grants[1].id.value, 1);
  REQUIRE((*site)->ingest_sync(world.sync({bundle}, {revocation}), wall_clock(), &accepted, &rejected).ok());
  CHECK_EQ(rejected, std::size_t{0});
  const std::vector<Receipt> receipts = (*site)->state().receipts;
  CHECK_EQ(count_kind(receipts, ReceiptKind::Accepted), std::size_t{1});
  CHECK_EQ(count_kind(receipts, ReceiptKind::Rejected), std::size_t{0});
}

GPF_TEST(site, a_publisher_stays_inside_the_conflict_domains_of_its_grant) {
  World world("site-domains");
  world.grants = {world.root_grant, world.delegate(world.publisher, AuthorityAction::PublishMandatory, {"power"}),
                  world.delegate(world.other_publisher, AuthorityAction::PublishMandatory, {"power"}),
                  world.delegate(world.other_publisher, AuthorityAction::PublishMandatory, {"cooling"})};
  auto site = world.open();
  REQUIRE(site.ok());
  const auto both = [&](MemberId issuer) {
    return world.bundle({make_rule(world.ids, "power", "max_kw", int_value(1), RuleClass::Mandatory),
                         make_rule(world.ids, "cooling", "target_c", int_value(20), RuleClass::Mandatory)},
                        Generation{1}, issuer);
  };
  std::size_t accepted = 0;
  std::size_t rejected = 0;
  REQUIRE((*site)->ingest_sync(world.sync({both(world.publisher)}), wall_clock(), &accepted, &rejected).ok());
  CHECK_EQ(accepted, std::size_t{0});
  CHECK_EQ(rejected, std::size_t{1});
  // Two grants that cover one domain each are enough together.
  REQUIRE((*site)->ingest_sync(world.sync({both(world.other_publisher)}), wall_clock(), &accepted, &rejected).ok());
  CHECK_EQ(accepted, std::size_t{1});
}

GPF_TEST(site, an_acceptance_that_lost_its_receipt_in_a_crash_gets_it_at_the_next_open) {
  World world("site-lost-receipt");
  const PolicyBundle bundle = world.limit(120);
  {
    auto site = world.open();
    REQUIRE(site.ok());
  }
  continue_log(world.store(), 1, StoreRecordKind::BundleAccepted, {encode_bundle_record(bundle)});
  for (int round = 0; round < 2; ++round) {
    auto site = world.open();
    REQUIRE(site.ok());
    CHECK_EQ((*site)->status().accepted_bundles, std::size_t{1});
    CHECK_EQ(count_kind((*site)->state().receipts, ReceiptKind::Accepted), std::size_t{1});
    CHECK_EQ((*site)->status().pending_receipts, std::size_t{1});
  }
}

GPF_TEST(site, a_failed_sync_is_no_verified_contact) {
  World world("site-failed-sync");
  auto site = world.open();
  REQUIRE(site.ok());
  REQUIRE((*site)->ingest_sync(world.sync({world.limit(120)}), ago(3 * kDay), nullptr, nullptr).ok());
  SyncResponseMessage broken = world.sync({});
  broken.catalog = make_catalog(Generation{2}, {{"power.metering", SemanticVersion{0, 1, 0}}});
  CHECK(!(*site)->ingest_sync(broken, wall_clock(), nullptr, nullptr).ok());
  auto compiled = (*site)->compile_effective_policy(wall_clock());
  REQUIRE(compiled.ok());
  REQUIRE(compiled->find("power", "max_kw") != nullptr);
  CHECK(compiled->find("power", "max_kw")->state == EntryState::Withheld);
}

GPF_TEST(site, an_open_connection_is_no_verified_contact_until_a_sync_was_applied) {
  World world("site-connection");
  auto site = world.open();
  REQUIRE(site.ok());
  REQUIRE((*site)->ingest_sync(world.sync({world.limit(120)}), ago(3 * kDay), nullptr, nullptr).ok());
  Federation federation(world);
  federation.response = world.sync({});
  Listener listener({[&](net::Socket& socket) { serve(socket, federation); }});
  REQUIRE((*site)->connect("127.0.0.1", listener.port()).ok());
  CHECK((*site)->is_connected());
  CHECK((*site)->status().partitioned);
  auto before = (*site)->compile_effective_policy(wall_clock());
  REQUIRE(before.ok());
  REQUIRE(before->find("power", "max_kw") != nullptr);
  CHECK(before->find("power", "max_kw")->state == EntryState::Withheld);

  REQUIRE((*site)->sync_once(wall_clock(), nullptr, nullptr).ok());
  CHECK(!(*site)->status().partitioned);
  auto after = (*site)->compile_effective_policy(wall_clock());
  REQUIRE(after.ok());
  CHECK(after->find("power", "max_kw")->state == EntryState::Active);
  (*site)->disconnect("done");
}

GPF_TEST(site, receipts_are_not_handed_to_another_federation) {
  World world("site-stranger");
  auto site = world.open();
  REQUIRE(site.ok());
  REQUIRE((*site)->record_receipt(world.receipt("for my own federation")).ok());
  Federation stranger(world);
  stranger.welcome.federation = make_federation(world.ids);
  Listener listener({[&](net::Socket& socket) { serve(socket, stranger); }});
  REQUIRE((*site)->connect("127.0.0.1", listener.port()).ok());
  const Status refused = (*site)->sync_once(wall_clock(), nullptr, nullptr);
  CHECK(!refused.ok());
  CHECK(refused.error.code == ErrorCode::Divergent);
  std::size_t reported = 0;
  CHECK(!(*site)->report_receipts(wall_clock(), &reported).ok());
  CHECK_EQ(reported, std::size_t{0});
  CHECK_EQ((*site)->status().pending_receipts, std::size_t{1});
  CHECK_EQ(stranger.recorded_count(), std::size_t{0});
}

// A coordinator of another federation answers the hello with an error and then takes receipts.
GPF_TEST(site, receipts_are_not_handed_over_after_a_refused_handshake) {
  World world("site-refused-hello");
  auto site = world.open();
  REQUIRE(site.ok());
  REQUIRE((*site)->record_receipt(world.receipt("for my own federation")).ok());
  Federation stranger(world);
  Listener listener({[&](net::Socket& socket) {
    (void)socket.receive_frame(limits::kMaxWireMessageBytes);
    ErrorMessage error;
    error.code = "wrong-federation";
    (void)say(socket, MessageType::ErrorReport, SequenceNumber{}, error_to_json(error));
    serve(socket, stranger);
  }});
  REQUIRE((*site)->connect("127.0.0.1", listener.port()).ok());
  CHECK(!(*site)->sync_once(wall_clock(), nullptr, nullptr).ok());
  CHECK(!(*site)->is_connected());
  CHECK(!(*site)->report_receipts(wall_clock(), nullptr).ok());
  CHECK_EQ((*site)->status().pending_receipts, std::size_t{1});
  CHECK_EQ(stranger.recorded_count(), std::size_t{0});
}

GPF_TEST(site, a_site_without_a_configured_root_does_not_take_itself_for_it) {
  World world("site-no-root");
  SiteConfig config = world.config();
  config.root_member = MemberId{};
  auto site = SiteRuntime::open(config);
  REQUIRE(site.ok());
  CHECK((*site)->ledger().root_member().is_nil());
  CHECK((*site)->ingest_sync(world.sync({}), wall_clock(), nullptr, nullptr).ok());
  CHECK((*site)->ledger().root_member().is_nil());
}

GPF_TEST(site, exactly_the_recorded_receipts_leave_the_queue) {
  World world("site-partial-ack");
  auto site = world.open();
  REQUIRE(site.ok());
  for (int i = 0; i < 7; ++i) REQUIRE((*site)->record_receipt(world.receipt("receipt " + std::to_string(i))).ok());
  Federation federation(world);
  federation.records = [](const Receipt& receipt) {
    return receipt.detail != "receipt 0" && receipt.detail != "receipt 4";
  };
  Listener listener({[&](net::Socket& socket) { serve(socket, federation); },
                     [&](net::Socket& socket) { serve(socket, federation); }});
  REQUIRE((*site)->connect("127.0.0.1", listener.port()).ok());
  std::size_t reported = 0;
  REQUIRE((*site)->report_receipts(wall_clock(), &reported).ok());
  CHECK_EQ(reported, std::size_t{5});
  CHECK_EQ(federation.recorded_count(), std::size_t{5});
  CHECK_EQ((*site)->status().pending_receipts, std::size_t{2});
  CHECK_EQ((*site)->status().reported_receipts, std::size_t{5});
  // The other two are the ones that are still waiting: a federation that takes them gets them.
  (*site)->disconnect("next session");
  {
    std::lock_guard<std::mutex> lock(federation.mutex);
    federation.records = nullptr;
  }
  REQUIRE((*site)->connect("127.0.0.1", listener.port()).ok());
  REQUIRE((*site)->report_receipts(wall_clock(), &reported).ok());
  CHECK_EQ(reported, std::size_t{2});
  CHECK_EQ(federation.recorded_count(), std::size_t{7});
  (*site)->disconnect("done");
}

// The coordinator of this release counts only the receipts before the first refused one.
GPF_TEST(site, a_refused_receipt_at_the_front_holds_back_no_other) {
  World world("site-leading-ack");
  auto site = world.open();
  REQUIRE(site.ok());
  for (int i = 0; i < 9; ++i) REQUIRE((*site)->record_receipt(world.receipt("receipt " + std::to_string(i))).ok());
  Listener listener({[&](net::Socket& socket) {
    while (true) {
      auto frame = socket.receive_frame(limits::kMaxWireMessageBytes);
      if (!frame.ok()) return;
      auto envelope = decode_frame(*frame);
      if (!envelope.ok()) return;
      auto report = receipt_report_from_json(envelope->body);
      if (!report.ok()) return;
      AckMessage ack;
      std::uint64_t leading = 0;
      for (const Receipt& receipt : report->receipts) {
        if (receipt.detail == "receipt 0") break;
        ++leading;
      }
      ack.request_id = SequenceNumber{leading};
      ack.reason_code = "receipts-recorded";
      if (!say(socket, MessageType::Ack, envelope->id, ack_to_json(ack))) return;
    }
  }});
  REQUIRE((*site)->connect("127.0.0.1", listener.port()).ok());
  std::size_t reported = 0;
  REQUIRE((*site)->report_receipts(wall_clock(), &reported).ok());
  CHECK_EQ(reported, std::size_t{8});
  CHECK_EQ((*site)->status().pending_receipts, std::size_t{1});
  (*site)->disconnect("done");
}

GPF_TEST(site, receipts_beyond_one_message_are_all_reported) {
  World world("site-many-receipts");
  {
    auto site = world.open();
    REQUIRE(site.ok());
  }
  continue_log(world.store(), 1, StoreRecordKind::ReceiptAppended, many_receipts(world, 5000, 0));
  auto site = world.open();
  REQUIRE(site.ok());
  CHECK_EQ((*site)->status().pending_receipts, std::size_t{5000});
  Federation federation(world);
  Listener listener({[&](net::Socket& socket) { serve(socket, federation); }});
  REQUIRE((*site)->connect("127.0.0.1", listener.port()).ok());
  std::size_t reported = 0;
  REQUIRE((*site)->report_receipts(wall_clock(), &reported).ok());
  CHECK_EQ(reported, std::size_t{5000});
  CHECK_EQ((*site)->status().pending_receipts, std::size_t{0});
  CHECK_EQ(federation.recorded_count(), std::size_t{5000});
  (*site)->disconnect("done");
}

GPF_TEST(site, long_receipts_fit_into_the_messages_they_are_sent_in) {
  World world("site-long-receipts");
  {
    auto site = world.open();
    REQUIRE(site.ok());
  }
  continue_log(world.store(), 1, StoreRecordKind::ReceiptAppended, many_receipts(world, 2200, 4000));
  auto site = world.open();
  REQUIRE(site.ok());
  Federation federation(world);
  Listener listener({[&](net::Socket& socket) { serve(socket, federation); }});
  REQUIRE((*site)->connect("127.0.0.1", listener.port()).ok());
  std::size_t reported = 0;
  CHECK((*site)->report_receipts(wall_clock(), &reported).ok());
  CHECK_EQ(reported, std::size_t{2200});
  CHECK_EQ(federation.recorded_count(), std::size_t{2200});
  (*site)->disconnect("done");
}

GPF_TEST(site, the_authority_epoch_of_the_federation_is_taken_over_and_kept) {
  World world("site-epoch");
  const PolicyBundle old_policy = world.limit(120);
  const std::vector<AuthorityGrant> old_grants = world.grants;
  {
    auto site = world.open();
    REQUIRE(site.ok());
    REQUIRE((*site)->ingest_sync(world.sync({old_policy}), wall_clock(), nullptr, nullptr).ok());
    // The root authority is established again under epoch 1; the old grants stay as history.
    world.root_grant = make_grant(world.ids, world.federation, world.root, world.root, GrantId{},
                                  AuthorityAction::Delegate, RuleScope::federation(), {}, at(0), at(0),
                                  Epoch{1});
    world.grants.push_back(world.delegate(world.publisher, AuthorityAction::PublishMandatory, {}, Epoch{1}));
    Federation federation(world);
    federation.welcome.authority_epoch = Epoch{1};
    federation.response = world.sync({});
    Listener listener({[&](net::Socket& socket) { serve(socket, federation); }});
    REQUIRE((*site)->connect("127.0.0.1", listener.port()).ok());
    REQUIRE((*site)->sync_once(wall_clock(), nullptr, nullptr).ok());
    CHECK_EQ((*site)->status().authority_epoch.value, std::uint64_t{1});
    (*site)->disconnect("done");
  }
  auto site = world.open();
  REQUIRE(site.ok());
  CHECK_EQ((*site)->status().authority_epoch.value, std::uint64_t{1});
  // What the old epoch allowed is fenced: its publisher can no longer bind this site.
  bool accepted = true;
  std::string reason;
  REQUIRE((*site)->accept_bundle(world.limit(90, Generation{2}, world.other_publisher), &accepted, &reason).ok());
  CHECK(!accepted);
  CHECK_EQ(reason, std::string(reasons::kAuthorityDenied));
}

GPF_TEST(site, a_listener_that_throws_is_reported_to_it_once) {
  World world("site-callback");
  auto site = world.open();
  REQUIRE(site.ok());
  std::vector<SiteEvent> events;
  (*site)->set_listener([&](const SiteEvent& event) {
    events.push_back(event);
    throw std::runtime_error("out of paper");
  });
  (*site)->disconnect("first");
  REQUIRE(events.size() == 2);
  CHECK(events[0].kind == SiteEventKind::Disconnected);
  CHECK(events[1].kind == SiteEventKind::CallbackFailed);
  CHECK(events[1].detail.find("out of paper") != std::string::npos);
}

GPF_TEST(site, a_stopped_site_is_not_connected_and_takes_no_connection) {
  World world("site-stopped");
  auto site = world.open();
  REQUIRE(site.ok());
  Federation federation(world);
  federation.response = world.sync({});
  Listener listener({[&](net::Socket& socket) { serve(socket, federation); },
                     [&](net::Socket& socket) { serve(socket, federation); }});
  REQUIRE((*site)->connect("127.0.0.1", listener.port()).ok());
  REQUIRE((*site)->sync_once(wall_clock(), nullptr, nullptr).ok());
  REQUIRE((*site)->shutdown().ok());
  CHECK(!(*site)->is_connected());
  const SiteStatus status = (*site)->status();
  CHECK(status.partitioned);
  CHECK(status.stopping);
  CHECK_EQ(status.worker_threads, std::size_t{0});
  CHECK(!(*site)->connect("127.0.0.1", listener.port()).ok());
  CHECK(!(*site)->is_connected());
}

GPF_TEST(site, a_lost_connection_is_reported_once_also_when_a_sync_waits_on_it) {
  World world("site-disconnect");
  auto site = world.open();
  REQUIRE(site.ok());
  std::atomic<int> lost{0};
  (*site)->set_listener([&](const SiteEvent& event) {
    if (event.kind == SiteEventKind::Disconnected) ++lost;
  });
  std::promise<void> heard;
  std::future<void> waiting = heard.get_future();
  Listener listener({[&](net::Socket& socket) {
    (void)socket.receive_frame(limits::kMaxWireMessageBytes);  // the hello, never answered
    heard.set_value();
    (void)socket.receive_frame(limits::kMaxWireMessageBytes);
  }});
  REQUIRE((*site)->connect("127.0.0.1", listener.port()).ok());
  std::atomic<bool> failed{false};
  std::thread sync([&] { failed = !(*site)->sync_once(wall_clock(), nullptr, nullptr).ok(); });
  waiting.wait();
  (*site)->disconnect("the operator ends it");
  sync.join();
  CHECK(failed.load());
  CHECK_EQ(lost.load(), 1);
  CHECK(!(*site)->is_connected());
}

GPF_TEST(site, a_broken_exchange_does_not_end_the_connection_that_replaced_it) {
  World world("site-reconnect");
  auto site = world.open();
  REQUIRE(site.ok());
  std::promise<void> heard;
  std::future<void> waiting = heard.get_future();
  Federation federation(world);
  federation.response = world.sync({world.limit(120)});
  Listener listener({[&](net::Socket& socket) {
                       (void)socket.receive_frame(limits::kMaxWireMessageBytes);
                       heard.set_value();
                       (void)socket.receive_frame(limits::kMaxWireMessageBytes);
                     },
                     [&](net::Socket& socket) { serve(socket, federation); }});
  REQUIRE((*site)->connect("127.0.0.1", listener.port()).ok());
  std::thread sync([&] { (void)(*site)->sync_once(wall_clock(), nullptr, nullptr); });
  waiting.wait();
  REQUIRE((*site)->connect("127.0.0.1", listener.port()).ok());
  sync.join();
  CHECK((*site)->is_connected());
  CHECK((*site)->sync_once(wall_clock(), nullptr, nullptr).ok());
  CHECK_EQ((*site)->status().accepted_bundles, std::size_t{1});
  (*site)->disconnect("done");
}

// Race: the requests and answers of two threads on one connection.
GPF_TEST(site, two_threads_get_the_answers_to_their_own_requests) {
  World world("site-two-threads");
  auto site = world.open();
  REQUIRE(site.ok());
  Federation federation(world);
  federation.response = world.sync({});
  Listener listener({[&](net::Socket& socket) { serve(socket, federation); }});
  REQUIRE((*site)->connect("127.0.0.1", listener.port()).ok());
  std::atomic<int> failed{0};
  std::thread reporter([&] {
    for (int i = 0; i < 150; ++i) {
      if (!(*site)->record_receipt(world.receipt("round " + std::to_string(i))).ok()) ++failed;
      if (!(*site)->report_receipts(wall_clock(), nullptr).ok()) ++failed;
      std::this_thread::sleep_for(std::chrono::microseconds(100));
    }
  });
  for (int i = 0; i < 150; ++i) {
    if (!(*site)->sync_once(wall_clock(), nullptr, nullptr).ok()) ++failed;
    std::this_thread::sleep_for(std::chrono::microseconds(100));
  }
  reporter.join();
  CHECK_EQ(failed.load(), 0);
  CHECK((*site)->is_connected());
  CHECK_EQ(federation.recorded_count(), std::size_t{150});
  (*site)->disconnect("done");
}
