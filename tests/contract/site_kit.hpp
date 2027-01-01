#pragma once
// A site with everything it needs to live, and a federation that says whatever a case wants it to.

#include "fixtures.hpp"

#include "gpf/codec.hpp"
#include "gpf/net.hpp"
#include "gpf/platform.hpp"
#include "gpf/protocol.hpp"
#include "gpf/runtime.hpp"
#include "gpf/store.hpp"

#include <cstddef>
#include <cstdint>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace gpf_site_kit {

using namespace gpf;
using namespace gpf_test;

inline Timestamp wall_clock() { return Timestamp{platform::system_now_millis()}; }
inline Timestamp ago(std::int64_t millis) { return Timestamp{platform::system_now_millis() - millis}; }

struct World {
  TempDirectory directory;
  IdGenerator ids;
  FederationId federation;
  MemberId root;
  MemberId publisher;
  MemberId other_publisher;
  MemberId member;
  SiteId site;
  MembershipBinding membership;
  CapabilityCatalog catalog;
  AuthorityGrant root_grant;
  std::vector<AuthorityGrant> grants;

  explicit World(const std::string& label, std::uint64_t seed = 2850)
      : directory(label), ids(seed), federation(make_federation(ids)), root(make_member(ids)),
        publisher(make_member(ids)), other_publisher(make_member(ids)), member(make_member(ids)),
        site(make_site(ids)) {
    membership.entries.emplace_back(member, site);
    catalog = make_catalog(Generation{1}, {{"power.metering", SemanticVersion{2, 1, 0}}});
    root_grant = make_grant(ids, federation, root, root, GrantId{}, AuthorityAction::Delegate,
                            RuleScope::federation());
    grants.push_back(root_grant);
    for (const MemberId holder : {publisher, other_publisher}) {
      grants.push_back(delegate(holder, AuthorityAction::PublishMandatory));
      grants.push_back(delegate(holder, AuthorityAction::PublishPolicy));
    }
  }

  AuthorityGrant delegate(MemberId holder, AuthorityAction action, std::vector<std::string> domains = {},
                          Epoch epoch = Epoch{}) {
    return make_grant(ids, federation, root, holder, root_grant.id, action, RuleScope::federation(),
                      std::move(domains), at(0), at(0), epoch);
  }

  // Published ten days ago, usable for two days after the last verified contact.
  PolicyBundle bundle(std::vector<Rule> rules, Generation generation = Generation{1},
                      MemberId issuer = MemberId{}) {
    return make_bundle(ids, federation, issuer.is_nil() ? publisher : issuer, generation, std::move(rules),
                       ago(10 * kDay), RuleScope::federation(),
                       StalenessPolicy::allow_last_known_valid(2 * kDay));
  }

  PolicyBundle limit(std::int64_t value, Generation generation = Generation{1}, MemberId issuer = MemberId{}) {
    return bundle({make_rule(ids, "power", "max_kw", int_value(value), RuleClass::Mandatory)}, generation,
                  issuer);
  }

  RevocationRecord revoke(RevocationTarget target, Id128 target_id, std::uint64_t sequence) {
    return make_revocation(ids, federation, target, target_id, root, "root", GrantId{}, sequence,
                           ago(kDay));
  }

  SyncResponseMessage sync(std::vector<PolicyBundle> bundles,
                           std::vector<RevocationRecord> revocations = {}) const {
    SyncResponseMessage response;
    response.bundles = std::move(bundles);
    response.revocations = std::move(revocations);
    response.grants = grants;
    response.catalog = catalog;
    response.has_catalog = true;
    return response;
  }

  std::filesystem::path store() const { return directory.child("site"); }

  SiteConfig config() const {
    SiteConfig out;
    out.federation = federation;
    out.member = member;
    out.site = site;
    out.root_member = root;
    out.store_directory = store();
    return out;
  }

  Result<std::unique_ptr<SiteRuntime>> open() const {
    auto runtime = SiteRuntime::open(config());
    if (runtime.ok()) (*runtime)->set_membership(membership);
    return runtime;
  }

  Receipt receipt(const std::string& detail) const {
    Receipt out;
    out.federation = federation;
    out.member = member;
    out.site = site;
    out.kind = ReceiptKind::Deferred;
    out.reason_code = "case";
    out.detail = detail;
    return out;
  }
};

inline void put_little_endian(std::string& out, std::uint64_t value, int bytes) {
  for (int i = 0; i < bytes; ++i) out.push_back(static_cast<char>((value >> (i * 8)) & 0xFFu));
}

// Continues the first log of a store that was created and closed, as a process of the first store
// epoch would have left it. Thousands of records this way take no time.
inline void continue_log(const std::filesystem::path& store, std::uint64_t first_sequence,
                         StoreRecordKind kind, const std::vector<std::string>& payloads) {
  std::ofstream log(store / "wal-1.log", std::ios::binary | std::ios::app);
  std::uint64_t sequence = first_sequence;
  for (const std::string& payload : payloads) {
    std::string frame("GPF1");
    frame.push_back(static_cast<char>(static_cast<std::uint8_t>(kind)));
    frame.push_back('\0');
    put_little_endian(frame, payload.size(), 4);
    put_little_endian(frame, crc32c(payload.data(), payload.size()), 4);
    put_little_endian(frame, 1, 8);
    put_little_endian(frame, sequence, 8);
    put_little_endian(frame, 0, 8);
    frame += payload;
    log.write(frame.data(), static_cast<std::streamsize>(frame.size()));
    ++sequence;
  }
}

inline std::vector<std::string> many_receipts(const World& world, std::size_t count, std::size_t detail_bytes) {
  std::vector<std::string> payloads;
  for (std::size_t i = 0; i < count; ++i) {
    Receipt receipt = world.receipt(std::to_string(i) + std::string(detail_bytes, 'x'));
    receipt.sequence = SequenceNumber{i + 1};
    receipt.id = derive_receipt_id(receipt);
    (void)seal_receipt(receipt);
    payloads.push_back(encode_receipt_record(receipt));
  }
  return payloads;
}

// What a federation answers. Receipts are recorded unless the case says otherwise.
struct Federation {
  WelcomeMessage welcome;
  SyncResponseMessage response;
  std::function<bool(const Receipt&)> records;
  std::mutex mutex;
  std::set<std::string> recorded;
  std::size_t reports{0};

  explicit Federation(const World& world) { welcome.federation = world.federation; }

  std::size_t recorded_count() {
    std::lock_guard<std::mutex> lock(mutex);
    return recorded.size();
  }
};

inline bool say(net::Socket& socket, MessageType type, SequenceNumber reply_to, JsonValue body) {
  Envelope envelope = make_envelope(type, SequenceNumber{1}, std::move(body));
  envelope.reply_to = reply_to;
  return socket.send_frame(encode_frame(envelope)).ok();
}

// Answers every request until the site hangs up. Like the released coordinator it names the
// request only in acknowledgements, and acknowledges receipts by their number.
inline void serve(net::Socket& socket, Federation& federation) {
  while (true) {
    auto frame = socket.receive_frame(limits::kMaxWireMessageBytes);
    if (!frame.ok()) return;
    auto envelope = decode_frame(*frame);
    if (!envelope.ok()) return;
    if (envelope->type == MessageType::Hello) {
      if (!say(socket, MessageType::Welcome, SequenceNumber{}, welcome_to_json(federation.welcome))) return;
    } else if (envelope->type == MessageType::SyncRequest) {
      if (!say(socket, MessageType::SyncResponse, SequenceNumber{}, sync_response_to_json(federation.response))) {
        return;
      }
    } else if (envelope->type == MessageType::ReceiptReport) {
      auto report = receipt_report_from_json(envelope->body);
      if (!report.ok()) return;
      std::uint64_t count = 0;
      {
        std::lock_guard<std::mutex> lock(federation.mutex);
        ++federation.reports;
        for (const Receipt& receipt : report->receipts) {
          if (federation.records && !federation.records(receipt)) continue;
          federation.recorded.insert(receipt.id.to_string());
          ++count;
        }
      }
      AckMessage ack;
      ack.request_id = SequenceNumber{count};
      ack.reason_code = "receipts-recorded";
      if (!say(socket, MessageType::Ack, envelope->id, ack_to_json(ack))) return;
    }
  }
}

// Listens on loopback and gives every connection to the next script.
class Listener {
 public:
  using Script = std::function<void(net::Socket&)>;

  explicit Listener(std::vector<Script> scripts) : scripts_(std::move(scripts)) {
    auto listener = net::Socket::listen("127.0.0.1", 0);
    if (!listener.ok()) return;
    listener_ = std::move(*listener.value);
    port_ = listener_.local_port();
    thread_ = std::thread([this] { run(); });
  }
  ~Listener() { stop(); }
  Listener(const Listener&) = delete;
  Listener& operator=(const Listener&) = delete;

  std::uint16_t port() const { return port_; }

  // Ends a connection that is still open and waits for the scripts.
  void stop() {
    if (!thread_.joinable()) return;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      stopping_ = true;
      for (const auto& peer : peers_) (void)peer->shutdown_both();
    }
    (void)net::Socket::connect("127.0.0.1", port_);  // wakes an accept that still waits
    thread_.join();
    listener_.close();
  }

 private:
  void run() {
    std::vector<std::thread> sessions;
    for (const Script& script : scripts_) {
      auto accepted = listener_.accept();
      if (!accepted.ok()) break;
      auto peer = std::make_shared<net::Socket>(std::move(*accepted.value));
      {
        std::lock_guard<std::mutex> lock(mutex_);
        if (stopping_) break;
        peers_.push_back(peer);
      }
      sessions.emplace_back([&script, peer] {
        script(*peer);
        (void)peer->shutdown_both();
      });
    }
    for (std::thread& session : sessions) session.join();
  }

  std::vector<Script> scripts_;
  net::Socket listener_;
  std::uint16_t port_{0};
  std::mutex mutex_;
  bool stopping_{false};
  std::vector<std::shared_ptr<net::Socket>> peers_;
  std::thread thread_;
};

inline std::size_t count_kind(const std::vector<Receipt>& receipts, ReceiptKind kind) {
  std::size_t count = 0;
  for (const Receipt& receipt : receipts) count += receipt.kind == kind ? 1u : 0u;
  return count;
}

}  // namespace gpf_site_kit
