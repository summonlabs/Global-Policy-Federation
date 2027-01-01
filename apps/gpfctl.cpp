// gpfctl — offline operations for Global Policy Federation artifacts.
//
// Nothing here is privileged: every subcommand reads or writes files and reports what it found.

#include "cli.hpp"
#include "gpf/effective.hpp"
#include "gpf/net.hpp"
#include "gpf/plan.hpp"
#include "gpf/protocol.hpp"
#include "gpf/platform.hpp"
#include "gpf/store.hpp"

#include <cstdint>
#include <exception>
#include <filesystem>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace gpf;

int fail(const std::string& message, int code = 1) {
  std::cerr << "gpfctl: " << message << "\n";
  return code;
}

// A result nobody received is not a success.
int print(const std::string& text, int code = 0) {
  if (!cli::print_text(text)) return fail("cannot write to standard output");
  return code;
}

int usage(int code) {
  return print(
      "gpfctl — Global Policy Federation offline tool\n"
      "\n"
      "usage:\n"
      "  gpfctl version\n"
      "  gpfctl scenario --seed N [--sites N] [--bundles N] --out FILE\n"
      "  gpfctl validate-plan FILE\n"
      "  gpfctl compile --plan FILE --site-index N --out FILE [--partitioned]\n"
      "                 [--runtime-version VERSION]\n"
      "  gpfctl verify-store DIR [--out FILE] [--json]\n"
      "  gpfctl explain --effective FILE --domain D --subject S\n",
      code);
}

int command_scenario(const std::vector<std::string>& arguments) {
  cli::CommandLine line = cli::parse_command_line(
      arguments, 2, {{"seed", true}, {"sites", true}, {"bundles", true}, {"out", true}});
  std::uint64_t seed = 1;
  std::uint64_t sites = 2;
  std::uint64_t bundles = 2;
  // The seed is printed so that a run can be reproduced, and JSON integers end at this value.
  cli::read_number(line, "seed", 0, INT64_MAX, seed);
  cli::read_number(line, "sites", 1, 64, sites);
  cli::read_number(line, "bundles", 1, 16, bundles);
  if (!line.problem.empty()) return fail(line.problem);
  if (!line.has("out")) return fail("scenario needs --out FILE");
  const std::string& out = line.text("out");
  auto plan = generate_scenario(seed, static_cast<std::size_t>(sites), static_cast<std::size_t>(bundles));
  if (!plan) return fail("cannot generate scenario: " + plan.error.to_string());
  const Status saved = save_plan(*plan, cli::path_of(out));
  if (!saved.ok()) return fail("cannot write plan: " + saved.error.to_string());
  return print(JsonValue::object({
                   {"event", JsonValue::text("scenario")},
                   {"seed", JsonValue::integer(static_cast<std::int64_t>(seed))},
                   {"sites", JsonValue::integer(static_cast<std::int64_t>(sites))},
                   {"bundles", JsonValue::integer(static_cast<std::int64_t>(bundles))},
                   {"federation", JsonValue::text(plan->federation.to_string())},
                   {"out", JsonValue::text(cli::printable(out))},
               }).dump(true) + "\n");
}

int command_validate_plan(const std::vector<std::string>& arguments) {
  const cli::CommandLine line = cli::parse_command_line(arguments, 2, {}, 1);
  if (!line.problem.empty()) return fail(line.problem);
  if (line.positional.empty()) return fail("validate-plan needs a file");
  auto plan = load_plan(cli::path_of(line.positional.front()));
  if (!plan) return fail("plan is not valid: " + plan.error.to_string());
  const Status validity = validate_plan(*plan);
  if (!validity.ok()) return fail("plan is not valid: " + validity.error.to_string());
  return print(JsonValue::object({
                   {"event", JsonValue::text("plan-valid")},
                   {"federation", JsonValue::text(plan->federation.to_string())},
                   {"sites", JsonValue::integer(static_cast<std::int64_t>(plan->sites.size()))},
                   {"grants", JsonValue::integer(static_cast<std::int64_t>(plan->grants.size()))},
                   {"bundles", JsonValue::integer(static_cast<std::int64_t>(plan->bundles.size()))},
                   {"catalog_generation",
                    JsonValue::integer(static_cast<std::int64_t>(plan->catalog.generation.value))},
               }).dump(true) + "\n");
}

int command_compile(const std::vector<std::string>& arguments) {
  cli::CommandLine line = cli::parse_command_line(arguments, 2,
                                                  {{"plan", true},
                                                   {"site-index", true},
                                                   {"out", true},
                                                   {"partitioned", false},
                                                   {"runtime-version", true}});
  std::uint64_t site_index = 0;
  cli::read_number(line, "site-index", 0, limits::kMaxSitesPerFederation, site_index);
  if (!line.problem.empty()) return fail(line.problem);
  if (!line.has("plan")) return fail("compile needs --plan FILE");
  // The tool compiles as a runtime of its own version; an operator may state a different one.
  auto runtime_version = line.has("runtime-version")
                             ? SemanticVersion::parse(line.text("runtime-version"))
                             : Result<SemanticVersion>::success(
                                   SemanticVersion{kVersionMajor, kVersionMinor, kVersionPatch});
  if (!runtime_version) return fail("invalid --runtime-version: " + runtime_version.error.to_string());
  const std::filesystem::path plan_path = cli::path_of(line.text("plan"));
  const bool to_file = line.has("out");
  const std::string out = to_file ? line.text("out") : std::string();
  if (to_file && cli::same_file(cli::path_of(out), plan_path)) {
    return fail("--out names the plan itself");
  }
  auto plan = load_plan(plan_path);
  if (!plan) return fail("cannot load plan: " + plan.error.to_string());
  if (site_index >= plan->sites.size()) return fail("site index is out of range");

  const PlanSite& entry = plan->sites[static_cast<std::size_t>(site_index)];
  EffectivePolicyInput input;
  input.federation = plan->federation;
  input.member = entry.member;
  input.site = entry.site;
  input.now = Timestamp{platform::system_now_millis()};
  input.accepted_bundles = plan->bundles;
  input.capability_catalog = plan->catalog;
  for (const CapabilityRef& capability : plan->catalog.capabilities) {
    input.capabilities.capabilities.push_back(capability);
  }
  input.capabilities.catalog_generation = plan->catalog.generation;
  input.membership = &plan->membership;
  input.partitioned = line.has("partitioned");
  input.runtime_version = *runtime_version;
  // Offline compilation has no site runtime, so a site's own declarations are the catalog's: the
  // difference between "unsupported" and "unknown" is exercised by the runtime tests.
  AuthorityLedger ledger(plan->federation);
  ledger.set_root_member(plan->root_member);
  const Status restored = ledger.restore(plan->grants, plan->revocations, Epoch{}, input.now);
  if (!restored.ok()) return fail("cannot restore authority: " + restored.error.to_string());
  input.authority = &ledger;

  auto compiled = compile_effective_policy(input);
  if (!compiled) return fail("compilation failed: " + compiled.error.to_string());
  const JsonValue document = effective_policy_to_json(*compiled);
  const std::string text = document.dump() + "\n";
  if (!to_file) return print(text);
  // The file is the input of explain, which reads it under the document limits.
  if (text.size() > limits::kMaxJsonDocumentBytes || !JsonValue::parse(text).ok()) {
    return fail("the compiled policy of this site is larger than a document explain can read");
  }
  const Status written = platform::write_file_atomic(cli::path_of(out), text);
  if (!written.ok()) return fail("cannot write compilation: " + written.error.to_string());
  return print(JsonValue::object({
                   {"event", JsonValue::text("compiled")},
                   {"entries", JsonValue::integer(static_cast<std::int64_t>(compiled->entries.size()))},
                   {"conflicts", JsonValue::integer(static_cast<std::int64_t>(compiled->conflicts.size()))},
                   {"receipts", JsonValue::integer(static_cast<std::int64_t>(compiled->receipts.size()))},
                   {"digest", JsonValue::text(compiled->digest.to_hex())},
                   {"out", JsonValue::text(cli::printable(out))},
               }).dump(true) + "\n");
}

// Verification looks at a store and leaves it as it is: a running site keeps its epoch, and a torn
// tail stays there to be examined.
int command_verify_store(const std::vector<std::string>& arguments) {
  const cli::CommandLine line =
      cli::parse_command_line(arguments, 2, {{"out", true}, {"json", false}}, 1);
  if (!line.problem.empty()) return fail(line.problem);
  if (line.positional.empty()) return fail("verify-store needs a directory");
  const std::filesystem::path directory = cli::path_of(line.positional.front());
  if (line.has("out") && cli::is_store_file(directory, cli::path_of(line.text("out")))) {
    return fail("--out names a file of the store itself");
  }
  StoreOpenOptions open_options;
  open_options.directory = directory;
  open_options.create_if_missing = false;
  open_options.read_only = true;
  auto store = DurableStore::open(open_options);
  if (!store) return fail("cannot open store: " + store.error.to_string());
  const RecoveryReport& report = store->recovery();
  const bool corrupt = report.outcome == RecoveryOutcome::InteriorCorruption;
  JsonValue summary = JsonValue::object({
      {"event", JsonValue::text("store")},
      {"store_id", JsonValue::text(store->identity().id.to_string())},
      {"federation", JsonValue::text(store->identity().federation.to_string())},
      {"member", JsonValue::text(store->identity().member.to_string())},
      {"site", JsonValue::text(store->identity().site.to_string())},
      {"recovery", JsonValue::text(recovery_outcome_name(report.outcome))},
      {"records_replayed", JsonValue::integer(static_cast<std::int64_t>(report.records_replayed))},
      {"bytes_discarded", JsonValue::integer(static_cast<std::int64_t>(report.bytes_discarded))},
      {"epoch", JsonValue::integer(static_cast<std::int64_t>(report.opened_epoch.value))},
      {"last_sequence", JsonValue::integer(static_cast<std::int64_t>(report.last_sequence.value))},
      {"writable", JsonValue::boolean(!corrupt)},
      {"detail", JsonValue::text(cli::printable(report.detail))},
  });
  JsonValue::Array notes;
  for (const std::string& note : report.notes) notes.push_back(JsonValue::text(cli::printable(note)));
  summary.set_field("notes", JsonValue::array(std::move(notes)));
  auto state = replay_records(store->identity(), store->records());
  if (state) {
    summary.set_field("accepted_bundles", JsonValue::integer(static_cast<std::int64_t>(state->accepted_bundles.size())));
    summary.set_field("overrides", JsonValue::integer(static_cast<std::int64_t>(state->overrides.size())));
    summary.set_field("receipts", JsonValue::integer(static_cast<std::int64_t>(state->receipts.size())));
    summary.set_field("applied_sequence", JsonValue::integer(static_cast<std::int64_t>(state->applied_sequence.value)));
    // Which local overrides this site holds, and the exact rule and generation each one is bound
    // to. This is the question an operator asks first when an override is not taking effect.
    JsonValue::Array held_overrides;
    for (const LocalOverride& record : state->overrides) {
      held_overrides.push_back(JsonValue::object({
          {"id", JsonValue::text(record.id.to_string())},
          {"subject", JsonValue::text(record.key())},
          {"target_rule", JsonValue::text(record.target_rule.to_string())},
          {"target_bundle", JsonValue::text(record.target_bundle.to_string())},
          {"target_generation",
           JsonValue::integer(static_cast<std::int64_t>(record.target_bundle_generation.value))},
          {"value", setting_value_to_json(record.value)},
          {"reason", JsonValue::text(cli::clip(record.reason, 96))},
      }));
    }
    summary.set_field("held_overrides", JsonValue::array(std::move(held_overrides)));
    JsonValue::Array recent_receipts;
    const std::size_t first = state->receipts.size() > 12 ? state->receipts.size() - 12 : 0;
    for (std::size_t i = first; i < state->receipts.size(); ++i) {
      const Receipt& receipt = state->receipts[i];
      recent_receipts.push_back(JsonValue::object({
          {"kind", JsonValue::text(receipt_kind_name(receipt.kind))},
          {"reason_code", JsonValue::text(receipt.reason_code)},
          {"rule", JsonValue::text(receipt.rule.to_string())},
          {"override", JsonValue::text(receipt.override_id.to_string())},
          {"detail", JsonValue::text(cli::clip(receipt.detail, 120))},
      }));
    }
    summary.set_field("recent_receipts", JsonValue::array(std::move(recent_receipts)));
  } else {
    summary.set_field("replay_error", JsonValue::text(cli::printable(state.error.to_string())));
  }
  const std::string text = summary.dump(true) + "\n";
  if (line.has("out")) {
    const Status written = platform::write_file_atomic(cli::path_of(line.text("out")), text);
    if (!written.ok()) return fail("cannot write store report: " + written.error.to_string());
  }
  const int printed = print(text);
  if (printed != 0) return printed;
  if (corrupt) return 3;
  // No site and no coordinator can open a store whose records do not replay.
  if (!state) return fail("the records of the store cannot be replayed: " + state.error.to_string());
  return 0;
}

int command_explain(const std::vector<std::string>& arguments) {
  const cli::CommandLine line = cli::parse_command_line(
      arguments, 2, {{"effective", true}, {"domain", true}, {"subject", true}});
  if (!line.problem.empty()) return fail(line.problem);
  if (!line.has("effective") || !line.has("domain") || !line.has("subject")) {
    return fail("explain needs --effective FILE --domain D --subject S");
  }
  auto text = platform::read_file(cli::path_of(line.text("effective")), limits::kMaxJsonDocumentBytes);
  if (!text) return fail("cannot read effective policy: " + text.error.to_string());
  auto parsed = JsonValue::parse(*text);
  if (!parsed) return fail("cannot parse effective policy: " + parsed.error.to_string());
  auto policy = effective_policy_from_json(*parsed);
  if (!policy) return fail("effective policy is not valid: " + policy.error.to_string());
  const EffectiveEntry entry = explain_subject(*policy, line.text("domain"), line.text("subject"));
  JsonValue::Array explanation;
  for (const std::string& reason : entry.explanation) {
    explanation.push_back(JsonValue::text(cli::printable(reason)));
  }
  return print(JsonValue::object({
                   {"domain", JsonValue::text(cli::printable(entry.domain))},
                   {"subject", JsonValue::text(cli::printable(entry.subject))},
                   {"state", JsonValue::text(entry_state_name(entry.state))},
                   {"binding", JsonValue::boolean(entry_state_is_binding(entry.state))},
                   {"value", setting_value_to_json(entry.value)},
                   {"class", JsonValue::text(rule_class_name(entry.effective_class))},
                   {"source_rule", JsonValue::text(entry.source_rule.to_string())},
                   {"source_bundle", JsonValue::text(entry.source_bundle.to_string())},
                   {"reason_code", JsonValue::text(entry.reason_code)},
                   {"detail", JsonValue::text(entry.detail)},
                   {"explanation", JsonValue::array(std::move(explanation))},
               }).dump(true) + "\n");
}

int run(const std::vector<std::string>& arguments) {
  if (arguments.size() < 2) return usage(2);
  const std::string& command = arguments[1];
  if (command == "version" || command == "--version") {
    return print("gpfctl " + std::to_string(kVersionMajor) + "." + std::to_string(kVersionMinor) + "." +
                 std::to_string(kVersionPatch) + " (protocol " + std::to_string(kProtocolVersion) + ")\n");
  }
  if (command == "help" || command == "--help") return usage(0);
  if (command == "scenario") return command_scenario(arguments);
  if (command == "validate-plan") return command_validate_plan(arguments);
  if (command == "compile") return command_compile(arguments);
  if (command == "verify-store") return command_verify_store(arguments);
  if (command == "explain") return command_explain(arguments);
  return usage(2);
}

}  // namespace

int main(int argc, char** argv) {
  try {
    net::ensure_initialized();
    return run(cli::arguments_of(argc, argv));
  } catch (const std::exception& error) {
    return fail(std::string("unexpected failure: ") + error.what());
  }
}
