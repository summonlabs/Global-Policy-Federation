// The promises of the wire protocol: every field arrives, nothing is taken on trust, every answer
// names its request, and nobody is sent a frame the reader refuses.
#include "contract/federation_kit.hpp"
#include "test_support.hpp"

#include <functional>
#include <string>
#include <utility>
#include <vector>

using namespace gpf;
using namespace gpf_test;

namespace {

struct Message {
  std::string name;
  JsonValue body;
  // Decodes and encodes again; empty when the reader refuses.
  std::function<std::string(const JsonValue&)> again;
};

template <class Decode, class Encode>
std::function<std::string(const JsonValue&)> through(Decode decode, Encode encode) {
  return [decode, encode](const JsonValue& body) {
    auto decoded = decode(body);
    return decoded.ok() ? encode(*decoded).dump() : std::string();
  };
}

Digest digest_of_text(const std::string& text) { return Sha256::hash(text); }

// One of each message, every field set and no two of them alike.
std::vector<Message> every_message(World& world) {
  const Rule rule = make_rule(world.ids, "power", "max_kw", int_value(4));
  const PolicyBundle bundle = world.bundle(world.first, {rule});
  const AuthorityGrant grant = world.right(world.first, AuthorityAction::PublishPolicy);
  const RevocationRecord revocation = world.revocation(RevocationTarget::Bundle, bundle.id.value, 7, world.root);
  const CapabilityCatalog catalog = make_catalog(Generation{6}, {{"power.metering", SemanticVersion{2, 1, 0}}});

  HelloMessage hello = world.hello();
  hello.site_epoch = Epoch{11};
  hello.local_generation = Generation{12};
  hello.applied_global_generation = Generation{13};
  hello.applied_policy_digest = digest_of_text("policy");
  hello.runtime_version = SemanticVersion{3, 4, 5};
  hello.capabilities = make_snapshot(Generation{14}, {{"cooling.liquid", SemanticVersion{1, 2, 3}}});
  hello.membership_digest = digest_of_text("membership");

  WelcomeMessage welcome;
  welcome.federation = world.config.federation;
  welcome.authority_epoch = Epoch{21};
  welcome.global_generation = Generation{22};
  welcome.session = SequenceNumber{23};
  welcome.catalog = catalog;
  welcome.has_catalog = true;

  SyncRequestMessage request;
  request.applied_global_generation = Generation{31};
  request.applied_policy_digest = digest_of_text("applied");

  PolicyUpdateMessage update;
  update.bundles = {bundle};
  update.revocations = {revocation};
  update.grants = {grant};
  update.catalog = catalog;
  update.has_catalog = true;

  SyncResponseMessage response;
  response.bundles = {bundle};
  response.revocations = {revocation};
  response.grants = {grant};
  response.catalog = catalog;
  response.has_catalog = true;
  response.complete = false;
  response.current_generation = Generation{41};

  ReceiptReportMessage receipts;
  receipts.receipts = {world.receipt("one"), world.receipt("two")};
  receipts.replay = true;

  OverrideReportMessage override_report;
  override_report.override_record =
      make_override(world.ids, world.config.federation, world.member, world.site, rule, bundle, Generation{2},
                    int_value(3), "operator", "local limit", grant.id, world.now);
  override_report.outcome_code = "applied";
  override_report.outcome_detail = "line\nbreak, \"quotes\" and \xC3\xA9";

  AckMessage ack;
  ack.request_id = SequenceNumber{51};
  ack.reason_code = "reason";
  ack.detail = "detail";
  ack.accepted = false;

  ErrorMessage error;
  error.code = "code";
  error.detail = "what";
  error.request_id = SequenceNumber{61};

  ShutdownMessage farewell;
  farewell.reason = "done";

  return {
      {"hello", hello_to_json(hello), through(hello_from_json, hello_to_json)},
      {"welcome", welcome_to_json(welcome), through(welcome_from_json, welcome_to_json)},
      {"sync-request", sync_request_to_json(request), through(sync_request_from_json, sync_request_to_json)},
      {"policy-update", policy_update_to_json(update), through(policy_update_from_json, policy_update_to_json)},
      {"sync-response", sync_response_to_json(response),
       through(sync_response_from_json, sync_response_to_json)},
      {"receipt-report", receipt_report_to_json(receipts),
       through(receipt_report_from_json, receipt_report_to_json)},
      {"override-report", override_report_to_json(override_report),
       through(override_report_from_json, override_report_to_json)},
      {"ack", ack_to_json(ack), through(ack_from_json, ack_to_json)},
      {"error", error_to_json(error), through(error_from_json, error_to_json)},
      {"shutdown", shutdown_to_json(farewell), through(shutdown_from_json, shutdown_to_json)},
  };
}

}  // namespace

GPF_TEST(protocol, every_answer_names_the_request_it_answers) {
  World world("answers");
  REQUIRE(world.open().ok());
  Peer peer(world);
  auto welcome = peer.ask(MessageType::Hello, 41, hello_to_json(world.hello()));
  REQUIRE(welcome.ok());
  CHECK_EQ(welcome->reply_to.value, std::uint64_t{41});
  auto answer = peer.ask(MessageType::SyncRequest, 42, sync_request_to_json(SyncRequestMessage{}));
  REQUIRE(answer.ok());
  CHECK_EQ(answer->reply_to.value, std::uint64_t{42});
  auto refused = peer.ask(MessageType::Hello, 43, JsonValue::object());
  REQUIRE(refused.ok());
  CHECK(refused->type == MessageType::ErrorReport);
  CHECK_EQ(refused->reply_to.value, std::uint64_t{43});
  auto error = error_from_json(refused->body);
  REQUIRE(error.ok());
  CHECK_EQ(error->request_id.value, std::uint64_t{43});
  CHECK(peer.finish().ok());
}

GPF_TEST(protocol, an_answer_with_more_elements_than_the_reader_takes_is_told_as_incomplete) {
  World world("elements");
  REQUIRE(world.open().ok());
  REQUIRE(world.admit(world.first).ok());
  for (int b = 0; b < 3; ++b) {
    std::vector<Rule> rules;
    for (int i = 0; i < 700; ++i) {
      Rule rule = make_rule(world.ids, "power", "s" + std::to_string(b) + "_" + std::to_string(i), int_value(1));
      for (int c = 0; c < 32; ++c) {
        rule.capability_requirements.push_back(
            CapabilityRequirement{"capability." + std::to_string(c), SemanticVersion{1, 0, 0}, false});
      }
      rules.push_back(std::move(rule));
    }
    REQUIRE(world.publish(world.bundle(world.first, std::move(rules))).ok());
  }
  Peer peer(world);
  auto answer = peer.sync(0);
  if (!answer.ok()) NOTE(answer.error.to_string());
  REQUIRE(answer.ok());
  CHECK(!answer->complete);
  CHECK(peer.finish().ok());
}

GPF_TEST(protocol, every_field_of_every_message_arrives) {
  World world("fields");
  for (const Message& message : every_message(world)) {
    auto parsed = JsonValue::parse(message.body.dump(true));
    REQUIRE(parsed.ok());
    NOTE(message.name);
    CHECK_EQ(message.again(*parsed), message.body.dump());
  }
}

GPF_TEST(protocol, a_missing_or_mistyped_field_is_refused_in_every_message) {
  World world("types");
  for (const Message& message : every_message(world)) {
    for (const auto& field : message.body.object_items()) {
      JsonValue::Object rest;
      for (const auto& other : message.body.object_items()) {
        if (other.first != field.first) rest.push_back(other);
      }
      if (!message.again(JsonValue::object(std::move(rest))).empty()) {
        NOTE(message.name + " without " + field.first);
        CHECK(false);
      }
      std::vector<JsonValue> wrong{JsonValue::null(), JsonValue::array({JsonValue::null()})};
      if (!field.second.is_bool()) wrong.push_back(JsonValue::boolean(true));
      if (field.second.is_int()) {
        wrong.push_back(JsonValue::integer(-1));
      } else {
        wrong.push_back(JsonValue::integer(1));
      }
      if (!field.second.is_string()) wrong.push_back(JsonValue::text("1"));
      for (const JsonValue& value : wrong) {
        JsonValue changed = message.body;
        changed.set_field(field.first, value);
        if (!message.again(changed).empty()) {
          NOTE(message.name + " with " + field.first + " = " + value.dump());
          CHECK(false);
        }
      }
    }
  }
  CHECK(true);
}
