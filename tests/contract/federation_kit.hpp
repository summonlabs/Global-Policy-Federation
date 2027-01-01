#pragma once
// A small federation built by hand and a peer that speaks the wire protocol to its coordinator.

#include "fixtures.hpp"
#include "gpf/net.hpp"
#include "gpf/platform.hpp"
#include "gpf/protocol.hpp"
#include "gpf/runtime.hpp"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace gpf_test {

struct World {
  TempDirectory directory;
  IdGenerator ids;
  FederationConfig config;
  MemberId root;
  MemberId first;
  MemberId second;
  MemberId member;
  MemberId other_member;
  SiteId site;
  Timestamp now{platform::system_now_millis()};
  AuthorityGrant root_grant;
  MembershipBinding membership;
  std::unique_ptr<FederationRuntime> runtime;

  explicit World(const std::string& label)
      : directory("federation-" + label), ids(811), root(make_member(ids)), first(make_member(ids)),
        second(make_member(ids)), member(make_member(ids)), other_member(make_member(ids)),
        site(make_site(ids)) {
    config.federation = make_federation(ids);
    config.root_member = root;
    config.coordinator_site = make_site(ids);
    config.store_directory = directory.child("coordinator");
    config.id_seed = 5;
    membership.entries.emplace_back(member, site);
    root_grant = make_grant(ids, config.federation, root, root, GrantId{}, AuthorityAction::Delegate,
                            RuleScope::federation());
  }

  // Opens the coordinator, the second time from what the first one left.
  Status open() {
    runtime.reset();
    auto opened = FederationRuntime::open(config);
    if (!opened.ok()) return Status::failure(opened.error);
    runtime = std::move(*opened.value);
    const Status bound = runtime->set_membership(membership);
    if (!bound.ok()) return bound;
    return runtime->add_root_grant(root_grant, now);
  }

  AuthorityGrant right(MemberId holder, AuthorityAction action, std::vector<std::string> domains = {},
                       RuleScope scope = RuleScope::federation()) {
    return make_grant(ids, config.federation, root, holder, root_grant.id, action, std::move(scope),
                      std::move(domains));
  }

  // Gives the member every right to publish.
  Status admit(MemberId publisher) {
    const Status mandatory =
        runtime->add_grant(right(publisher, AuthorityAction::PublishMandatory), now, &membership);
    if (!mandatory.ok()) return mandatory;
    return runtime->add_grant(right(publisher, AuthorityAction::PublishPolicy), now, &membership);
  }

  PolicyBundle bundle(MemberId issuer, std::vector<Rule> rules, RuleScope scope = RuleScope::federation()) {
    return make_bundle(ids, config.federation, issuer, Generation{1}, std::move(rules), now,
                       std::move(scope));
  }

  PolicyBundle small_bundle(MemberId issuer, const std::string& subject) {
    return bundle(issuer, {make_rule(ids, "power", subject, int_value(1))});
  }

  Status publish(const PolicyBundle& what, std::string* reason = nullptr) {
    return runtime->publish_bundle(what, now, reason);
  }

  RevocationRecord revocation(RevocationTarget target, Id128 id, std::uint64_t sequence,
                              MemberId actor, GrantId authority = GrantId{}) {
    return make_revocation(ids, config.federation, target, id, actor, "operator", authority, sequence, now);
  }

  Receipt receipt(const std::string& detail) const {
    Receipt out;
    out.federation = config.federation;
    out.member = member;
    out.site = site;
    out.kind = ReceiptKind::Applied;
    out.reason_code = "applied";
    out.detail = detail;
    out.at = now;
    out.sequence = SequenceNumber{1};
    const Status sealed = seal_receipt(out);
    (void)sealed;
    return out;
  }

  HelloMessage hello() const {
    HelloMessage out;
    out.federation = config.federation;
    out.member = member;
    out.site = site;
    out.runtime_version = SemanticVersion{1, 0, 0};
    return out;
  }

  SiteConfig site_config() const {
    SiteConfig out;
    out.federation = config.federation;
    out.member = member;
    out.site = site;
    out.root_member = root;
    out.store_directory = directory.child("site");
    out.id_seed = 9;
    return out;
  }

  std::uintmax_t journal_bytes() const {
    std::uintmax_t bytes = 0;
    std::error_code error;
    for (const auto& entry : std::filesystem::directory_iterator(config.store_directory, error)) {
      if (entry.path().filename().string().rfind("wal-", 0) == 0) bytes += entry.file_size();
    }
    return bytes;
  }
};

// While this lives the coordinator's journal refuses every record: the store cannot confirm that it
// still owns its directory. Afterwards the journal works again.
class RefusingJournal {
 public:
  explicit RefusingJournal(const World& world)
      : manifest_(world.config.store_directory / "MANIFEST"), hidden_(world.config.store_directory / "HIDDEN") {
    std::filesystem::rename(manifest_, hidden_, error_);
  }
  ~RefusingJournal() {
    std::error_code error;
    std::filesystem::rename(hidden_, manifest_, error);
  }
  RefusingJournal(const RefusingJournal&) = delete;
  RefusingJournal& operator=(const RefusingJournal&) = delete;
  bool active() const { return !error_; }

 private:
  std::filesystem::path manifest_;
  std::filesystem::path hidden_;
  std::error_code error_;
};

// One session of a hand-written peer, served by serve_once() on a thread of its own.
class Peer {
 public:
  explicit Peer(World& world) : runtime_(*world.runtime) {
    const std::uint16_t port = runtime_.port();
    const Timestamp now = world.now;
    server_ = std::thread([this, now] { served_ = runtime_.serve_once(now); });
    auto connected = net::Socket::connect("127.0.0.1", port);
    if (connected.ok()) socket = std::move(*connected.value);
  }
  ~Peer() { (void)finish(); }
  Peer(const Peer&) = delete;
  Peer& operator=(const Peer&) = delete;

  Result<Envelope> ask(MessageType type, std::uint64_t id, JsonValue body) {
    const Status sent =
        socket.send_frame(encode_frame(make_envelope(type, SequenceNumber{id}, std::move(body))));
    if (!sent.ok()) return Result<Envelope>::failure(sent.error);
    auto frame = socket.receive_frame(limits::kMaxWireMessageBytes);
    if (!frame.ok()) return Result<Envelope>::failure(frame.error);
    return decode_frame(*frame);
  }

  bool is_answered_with(MessageType expected, MessageType type, std::uint64_t id, JsonValue body) {
    auto answer = ask(type, id, std::move(body));
    return answer.ok() && answer->type == expected;
  }

  Result<SyncResponseMessage> sync(std::uint64_t applied) {
    SyncRequestMessage request;
    request.applied_global_generation = Generation{applied};
    auto answer = ask(MessageType::SyncRequest, 2, sync_request_to_json(request));
    if (!answer.ok()) return Result<SyncResponseMessage>::failure(answer.error);
    if (answer->type != MessageType::SyncResponse) {
      return Result<SyncResponseMessage>::failure(ErrorCode::Refused, message_type_name(answer->type));
    }
    return sync_response_from_json(answer->body);
  }

  Result<AckMessage> report(std::vector<Receipt> receipts) {
    ReceiptReportMessage message;
    message.receipts = std::move(receipts);
    auto answer = ask(MessageType::ReceiptReport, 3, receipt_report_to_json(message));
    if (!answer.ok()) return Result<AckMessage>::failure(answer.error);
    if (answer->type != MessageType::Ack) {
      return Result<AckMessage>::failure(ErrorCode::Refused, message_type_name(answer->type));
    }
    return ack_from_json(answer->body);
  }

  // Leaves, and says how serve_once() ended.
  Status finish() {
    const bool connected = socket.is_open() || used_;
    socket.close();
    if (server_.joinable()) {
      if (!connected) runtime_.stop();
      server_.join();
    }
    return served_;
  }

  // The peer's own end closes the connection when it reads a frame above its bound, so the caller
  // says that there was one.
  void leave_in_the_middle_of_an_answer() {
    used_ = socket.is_open();
    auto header = socket.receive_frame(16);
    (void)header;
  }

  net::Socket socket;

 private:
  FederationRuntime& runtime_;
  std::thread server_;
  Status served_{};
  bool used_{false};
};

// The subjects of every rule in the bundles, sorted.
inline std::vector<std::string> subjects_of(const std::vector<PolicyBundle>& bundles) {
  std::vector<std::string> out;
  for (const PolicyBundle& bundle : bundles) {
    for (const Rule& rule : bundle.rules) out.push_back(rule.subject);
  }
  std::sort(out.begin(), out.end());
  return out;
}

}  // namespace gpf_test
