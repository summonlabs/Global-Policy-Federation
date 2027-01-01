// gpf-federation and gpf-site over real TCP on loopback: exit codes, summaries, and what one peer
// may do to the others.

#include "program_kit.hpp"

#include "gpf/net.hpp"
#include "gpf/protocol.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

using namespace program_kit;

namespace {

const std::string kSite = GPF_SITE_PATH;

// The summary a site prints; null when it is not a JSON document.
JsonValue site_summary(const Ended& ended) {
  auto document = JsonValue::parse(ended.out);
  return document.ok() ? *document : JsonValue::null();
}

JsonValue entry_of(const JsonValue& summary, const std::string& subject) {
  const JsonValue* effective = summary.find("effective");
  const JsonValue* entries = effective != nullptr ? effective->find("entries") : nullptr;
  if (entries == nullptr) return JsonValue::null();
  for (const JsonValue& entry : entries->array_items()) {
    const JsonValue* name = entry.find("subject");
    if (name != nullptr && name->as_string() == subject) return entry;
  }
  return JsonValue::null();
}

}  // namespace

GPF_TEST(cluster, a_wrong_option_of_a_site_creates_no_store) {
  TempDirectory directory("cluster");
  const std::filesystem::path plan = directory.child("plan.json");
  const std::filesystem::path store = directory.child("store");
  REQUIRE(save_plan(*generate_scenario(7, 2, 1), plan).ok());
  // Nobody listens on port 1. A wrong option is refused before that matters.
  const std::vector<std::vector<std::string>> wrong = {
      {"--sync-count", "0"},
      {"--sync-count", "1x"},
      {"--sync-count", "-1"},
      {"--sync-count"},
      {"--capabilties", "none"},
      {"--capabilities", "power.metering"},
      {"--capabilities", "power.metering=2.1"},
      {"--capabilities", "power.metering=2.1.0,power.metering=2.2.0"},
      {"--capabilities", "power.metering=2.1.0, cooling.liquid=1.4.0"},
      {"--override", "power=95"},
      {"--override", "power/max_kw"},
      {"--override", "/max_kw=95"},
      {"--override", "power/max_kw=99999999999999999999"},
      {"--override", "power/max_kw=95", "--override-reason="},
      {"--override", "power/max_kw=95", "--override", "power/max_kw=96"},
      {"--seed", "x"},
      {"--json=yes"},
      {"stray"}};
  for (const std::vector<std::string>& words : wrong) {
    const Ended ended = run(directory, kSite, site_arguments(plan, store, "127.0.0.1:1", words));
    if (ended.code != 1) NOTE("accepted: " + joined(words));
    REQUIRE(ended.code == 1);
    CHECK(!ended.err.empty());
    REQUIRE(!std::filesystem::exists(store));
  }
}

GPF_TEST(cluster, an_endpoint_or_site_index_out_of_range_creates_no_store) {
  TempDirectory directory("cluster");
  const std::filesystem::path plan = directory.child("plan.json");
  const std::filesystem::path store = directory.child("store");
  REQUIRE(save_plan(*generate_scenario(7, 2, 1), plan).ok());
  for (const char* endpoint : {"127.0.0.1:1x", "127.0.0.1:0", "127.0.0.1:65537", "127.0.0.1:-1", "127.0.0.1", ":1",
                               "127.0.0.1:", "no host:1"}) {
    const Ended ended = run(directory, kSite, site_arguments(plan, store, endpoint));
    if (ended.code != 1) NOTE(std::string("accepted: ") + endpoint);
    REQUIRE(ended.code == 1);
    REQUIRE(!std::filesystem::exists(store));
  }
  for (const char* index : {"2", "0x1", "1x", "-1"}) {
    const Ended ended = run(directory, kSite,
                            {"run", "--plan", text_of(plan), "--site-index", index, "--store", text_of(store),
                             "--connect", "127.0.0.1:1"});
    if (ended.code != 1) NOTE(std::string("accepted: ") + index);
    REQUIRE(ended.code == 1);
    REQUIRE(!std::filesystem::exists(store));
  }
}

GPF_TEST(cluster, a_wrong_option_of_a_coordinator_creates_no_store) {
  TempDirectory directory("cluster");
  const std::filesystem::path plan = directory.child("plan.json");
  const std::filesystem::path store = directory.child("store");
  REQUIRE(save_plan(*generate_scenario(7, 2, 1), plan).ok());
  const std::vector<std::vector<std::string>> wrong = {
      {"--sessions", "0"}, {"--sessions", "x"},  {"--sessions", "1", "--sessions", "2"}, {"--port", "65536"},
      {"--port", "46000x"}, {"--port", "-1"},    {"--port"},                             {"--prot", "0"},
      {"--seed", ""},       {"stray"}};
  for (const std::vector<std::string>& words : wrong) {
    std::vector<std::string> arguments{"serve", "--plan", text_of(plan), "--store", text_of(store)};
    arguments.insert(arguments.end(), words.begin(), words.end());
    const Ended ended = run(directory, GPF_FEDERATION_PATH, arguments);
    if (ended.code != 1) NOTE("accepted: " + joined(words));
    REQUIRE(ended.code == 1);
    CHECK(!ended.err.empty());
    REQUIRE(!std::filesystem::exists(store));
  }
}

GPF_TEST(cluster, a_refused_handshake_is_a_failure_and_no_contact) {
  TempDirectory directory("cluster");
  const std::filesystem::path ours = directory.child("ours.json");
  const std::filesystem::path theirs = directory.child("theirs.json");
  REQUIRE(save_plan(*generate_scenario(7, 1, 1), ours).ok());
  REQUIRE(save_plan(*generate_scenario(8, 1, 1), theirs).ok());
  Coordinator coordinator;
  REQUIRE(start_coordinator(coordinator, directory, theirs, directory.child("coordinator"), 1));
  const Ended ended = run(directory, kSite, site_arguments(ours, directory.child("site"), coordinator.endpoint()));
  CHECK_EQ(ended.code, 1);
  CHECK(!ended.err.empty());
  const JsonValue summary = site_summary(ended);
  CHECK_EQ(number(summary, "syncs"), std::int64_t{0});
  CHECK_EQ(field(summary, "partitioned"), std::string("true"));
  CHECK_EQ(number(summary, "reported_this_run"), std::int64_t{0});
}

GPF_TEST(cluster, a_federation_lost_between_two_syncs_was_not_reachable) {
  TempDirectory directory("cluster");
  const std::filesystem::path plan_path = directory.child("plan.json");
  auto plan = generate_scenario(7, 1, 1);
  REQUIRE(plan.ok());
  REQUIRE(save_plan(*plan, plan_path).ok());
  auto listener = net::Socket::listen("127.0.0.1", 0);
  REQUIRE(listener.ok());
  // Answers one handshake and one sync, then the connection is gone.
  std::thread federation([&] {
    auto session = listener->accept();
    if (!session.ok()) return;
    (void)session->receive_frame(limits::kMaxWireMessageBytes);
    WelcomeMessage welcome;
    welcome.federation = plan->federation;
    (void)session->send_frame(
        encode_frame(make_envelope(MessageType::Welcome, SequenceNumber{1}, welcome_to_json(welcome))));
    (void)session->receive_frame(limits::kMaxWireMessageBytes);
    (void)session->send_frame(encode_frame(
        make_envelope(MessageType::SyncResponse, SequenceNumber{1}, sync_response_to_json(SyncResponseMessage{}))));
    (void)session->receive_frame(limits::kMaxWireMessageBytes);
    session->close();
  });
  const std::string endpoint = "127.0.0.1:" + std::to_string(listener->local_port());
  const Ended ended = run(directory, kSite, site_arguments(plan_path, directory.child("site"), endpoint, {"--sync-count", "3"}));
  federation.join();
  CHECK_EQ(ended.code, 2);
  CHECK(!ended.err.empty());
  const JsonValue summary = site_summary(ended);
  CHECK_EQ(number(summary, "syncs"), std::int64_t{1});
  CHECK_EQ(field(summary, "connected"), std::string("false"));
  CHECK_EQ(field(summary, "partitioned"), std::string("true"));
}

GPF_TEST(cluster, a_session_one_peer_broke_leaves_the_others_their_budget) {
  TempDirectory directory("cluster");
  const std::filesystem::path plan = directory.child("plan.json");
  REQUIRE(save_plan(*generate_scenario(7, 1, 1), plan).ok());
  Coordinator coordinator;
  REQUIRE(start_coordinator(coordinator, directory, plan, directory.child("coordinator"), 2));
  {
    auto broken = net::Socket::connect("127.0.0.1", coordinator.port);
    REQUIRE(broken.ok());
    const JsonValue nothing = JsonValue::object({{"applied_global_generation", JsonValue::text("none")}});
    REQUIRE(broken->send_frame(encode_frame(make_envelope(MessageType::SyncRequest, SequenceNumber{1}, nothing))).ok());
    (void)broken->receive_frame(limits::kMaxWireMessageBytes);
  }
  const Ended ended = run(directory, kSite, site_arguments(plan, directory.child("site"), coordinator.endpoint()));
  CHECK_EQ(ended.code, 0);
  REQUIRE(ended.code == 0);
  int code = -1;
  const JsonValue summary = summary_of(coordinator, code);
  CHECK_EQ(code, 0);
  CHECK_EQ(number(summary, "sessions"), std::int64_t{2});
}

GPF_TEST(cluster, a_refused_override_names_the_reason_of_the_compiler) {
  TempDirectory directory("cluster");
  const std::filesystem::path plan = directory.child("plan.json");
  // The second publication of a publisher forbids the override the first one allowed.
  REQUIRE(save_plan(*generate_scenario(7, 1, 2), plan).ok());
  Coordinator coordinator;
  REQUIRE(start_coordinator(coordinator, directory, plan, directory.child("coordinator"), 2));
  const std::filesystem::path store = directory.child("site");
  const Ended refused = run(directory, kSite, site_arguments(plan, store, coordinator.endpoint(),
                                                             {"--override", "power/max_kw=95"}));
  CHECK_EQ(refused.code, 0);
  CHECK_EQ(field(site_summary(refused), "override_state"), std::string("\"refused:override-prohibited\""));
  const Ended nobody = run(directory, kSite, site_arguments(plan, store, coordinator.endpoint(),
                                                            {"--override", "power/nobody=1"}));
  CHECK_EQ(nobody.code, 0);
  CHECK_EQ(field(site_summary(nobody), "override_state"), std::string("\"refused:override-without-base\""));
}

GPF_TEST(cluster, every_override_creates_the_next_local_generation) {
  TempDirectory directory("cluster");
  const std::filesystem::path plan = directory.child("plan.json");
  REQUIRE(save_plan(*generate_scenario(7, 1, 1), plan).ok());
  Coordinator coordinator;
  REQUIRE(start_coordinator(coordinator, directory, plan, directory.child("coordinator"), 2));
  const std::filesystem::path store = directory.child("site");
  const std::vector<std::string> first{"--capabilities", capabilities(), "--override", "power/max_kw=95"};
  const Ended one = run(directory, kSite, site_arguments(plan, store, coordinator.endpoint(), first));
  CHECK_EQ(field(site_summary(one), "override_state"), std::string("\"applied\""));
  CHECK_EQ(number(site_summary(one), "local_generation"), std::int64_t{1});
  const Ended two = run(directory, kSite, site_arguments(plan, store, coordinator.endpoint(), {"--override", "power/max_kw=90"}));
  const JsonValue summary = site_summary(two);
  CHECK_EQ(number(summary, "local_generation"), std::int64_t{2});
  // The summary never calls an override applied while another value is in force.
  const JsonValue entry = entry_of(summary, "power/max_kw");
  const JsonValue* value = entry.find("value");
  REQUIRE(value != nullptr);
  CHECK_EQ(field(summary, "override_state") == "\"applied\"", number(*value, "integer") == 90);
}

GPF_TEST(cluster, an_override_speaks_the_type_of_its_subject) {
  TempDirectory directory("cluster");
  const std::filesystem::path path = directory.child("plan.json");
  auto plan = generate_scenario(7, 1, 1);
  REQUIRE(plan.ok());
  for (PolicyBundle& bundle : plan->bundles) {
    for (Rule& rule : bundle.rules) {
      if (rule.subject == "max_kw") rule.value = text_value("120");
    }
    normalize_bundle(bundle);
    REQUIRE(seal_bundle(bundle).ok());
  }
  REQUIRE(save_plan(*plan, path).ok());
  Coordinator coordinator;
  REQUIRE(start_coordinator(coordinator, directory, path, directory.child("coordinator"), 1));
  const Ended ended = run(directory, kSite, site_arguments(path, directory.child("site"), coordinator.endpoint(),
                                                           {"--capabilities", capabilities(), "--override", "power/max_kw=95"}));
  CHECK_EQ(ended.code, 0);
  const JsonValue summary = site_summary(ended);
  CHECK_EQ(field(summary, "override_state"), std::string("\"applied\""));
  const JsonValue entry = entry_of(summary, "power/max_kw");
  const JsonValue* value = entry.find("value");
  REQUIRE(value != nullptr);
  const JsonValue* text = value->find("text");
  REQUIRE(text != nullptr);
  CHECK_EQ(text->as_string(), std::string("95"));
}

GPF_TEST(cluster, a_summary_is_json_whatever_the_reason_is_written_in) {
  TempDirectory directory("cluster");
  const std::filesystem::path plan = directory.child("plan.json");
  REQUIRE(save_plan(*generate_scenario(7, 1, 1), plan).ok());
  Coordinator coordinator;
  REQUIRE(start_coordinator(coordinator, directory, plan, directory.child("coordinator"), 2));
  for (const std::string& start_text : {std::string(), std::string("x")}) {
    std::string reason = start_text;
    for (int i = 0; i < 90; ++i) reason += "\xC3\xBC";
    const Ended ended = run(directory, kSite,
                            site_arguments(plan, directory.child("site" + start_text), coordinator.endpoint(),
                                           {"--capabilities", capabilities(), "--override", "power/max_kw=95",
                                            "--override-reason", reason}));
    CHECK_EQ(ended.code, 0);
    auto summary = JsonValue::parse(ended.out);
    if (!summary.ok()) NOTE(summary.error.to_string());
    CHECK(summary.ok());
  }
}

GPF_TEST(cluster, a_trail_longer_than_one_report_is_reported_in_full) {
  TempDirectory directory("cluster");
  const std::filesystem::path plan_path = directory.child("plan.json");
  auto plan = generate_scenario(7, 1, 1);
  REQUIRE(plan.ok());
  REQUIRE(save_plan(*plan, plan_path).ok());
  const std::filesystem::path site_store = directory.child("site");
  const std::filesystem::path coordinator_store = directory.child("coordinator");
  const std::size_t known = limits::kMaxPendingReceipts;
  {
    StoreOpenOptions site;
    site.directory = site_store;
    site.identity.federation = plan->federation;
    site.identity.member = plan->sites[0].member;
    site.identity.site = plan->sites[0].site;
    StoreOpenOptions federation;
    federation.directory = coordinator_store;
    federation.identity.federation = plan->federation;
    federation.identity.member = plan->root_member;
    federation.identity.site = plan->coordinator_site;
    auto one = DurableStore::open(site);
    auto two = DurableStore::open(federation);
    REQUIRE(one.ok() && two.ok());
    std::string log;
    std::string shared;
    for (std::size_t i = 0; i < known + 8; ++i) {
      Receipt receipt;
      receipt.federation = plan->federation;
      receipt.member = plan->sites[0].member;
      receipt.site = plan->sites[0].site;
      receipt.kind = ReceiptKind::Applied;
      receipt.reason_code = "policy-current";
      receipt.detail = "decision " + std::to_string(i);
      receipt.rule = plan->bundles[0].rules[0].id;
      receipt.bundle = plan->bundles[0].id;
      receipt.local_generation = Generation{i + 1};
      receipt.at = Timestamp{static_cast<Millis>(i + 1)};
      receipt.sequence = SequenceNumber{i + 1};
      receipt.id = derive_receipt_id(receipt);
      REQUIRE(seal_receipt(receipt).ok());
      log += log_record(StoreRecordKind::ReceiptAppended, encode_receipt_record(receipt), one->epoch().value, i + 1);
      if (i + 1 == known) shared = log;
    }
    REQUIRE(platform::append_file_durable(site_store / "wal-1.log", log).ok());
    REQUIRE(platform::append_file_durable(coordinator_store / "wal-1.log", shared).ok());
  }
  Coordinator coordinator;
  REQUIRE(start_coordinator(coordinator, directory, plan_path, coordinator_store, 1));
  const Ended ended = run(directory, kSite, site_arguments(plan_path, site_store, coordinator.endpoint()));
  CHECK_EQ(ended.code, 0);
  const JsonValue summary = site_summary(ended);
  CHECK_EQ(number(summary, "pending_receipts"), std::int64_t{0});
  int code = -1;
  const JsonValue collected = summary_of(coordinator, code);
  CHECK_EQ(number(collected, "collected_receipts"), number(summary, "receipts"));
}

GPF_TEST(cluster, a_coordinator_that_cannot_announce_itself_does_not_serve) {
  TempDirectory directory("cluster");
  const std::filesystem::path plan = directory.child("plan.json");
  REQUIRE(save_plan(*generate_scenario(7, 1, 1), plan).ok());
  const Ended ended = run(directory, GPF_FEDERATION_PATH,
                          {"serve", "--plan", text_of(plan), "--store", text_of(directory.child("store"))},
                          Output::Refused);
  CHECK_EQ(ended.code, 1);
  CHECK(!ended.err.empty());
}
