// gpf-site — an independent site policy process.
//
// The site owns its durable state, its local overrides and its effective policy. It accepts policy
// from the federation, activates it, reports receipts, and keeps working through a partition
// exactly as far as its accepted policy permits.

#include "cli.hpp"
#include "gpf/plan.hpp"
#include "gpf/platform.hpp"
#include "gpf/runtime.hpp"

#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace gpf;

int fail(const std::string& message, int code = 1) {
  std::cerr << "gpf-site: " << message << "\n";
  return code;
}

int usage(int code) {
  if (!cli::print_text(
          "gpf-site — Global Policy Federation site agent\n"
          "\n"
          "usage:\n"
          "  gpf-site run --plan FILE --site-index N --store DIR --connect HOST:PORT\n"
          "               [--sync-count N] [--seed N] [--capabilities NAME=VERSION,...|none]\n"
          "               [--override DOMAIN/SUBJECT=VALUE] [--override-reason TEXT]\n"
          "               [--override-author TEXT] [--out FILE] [--json]\n"
          "\n"
          "exit codes: 0 synced, 2 partitioned (no federation contact), 1 failure\n")) {
    return fail("cannot write to standard output");
  }
  return code;
}

bool parse_endpoint(const std::string& text, std::string* host, std::uint16_t* port) {
  const std::size_t colon = text.rfind(':');
  if (colon == std::string::npos || colon == 0) return false;
  std::string name = text.substr(0, colon);
  // An IPv6 literal may stand in brackets, which separate it from the port.
  if (name.size() > 2 && name.front() == '[' && name.back() == ']') name = name.substr(1, name.size() - 2);
  std::uint64_t value = 0;
  if (!cli::parse_whole_number(text.substr(colon + 1), 65535, value) || value == 0) return false;
  if (!net::is_valid_host(name)) return false;
  *host = name;
  *port = static_cast<std::uint16_t>(value);
  return true;
}

// The capabilities of one --capabilities option, checked as a whole before anything is stored.
Status parse_capabilities(const std::string& text, SiteCapabilitySnapshot& declaration) {
  if (text == "none") return Status::success();
  for (const std::string& entry : split_ascii(text, ',')) {
    const std::size_t equals = entry.find('=');
    if (equals == std::string::npos) {
      return Status::failure(ErrorCode::InvalidArgument, "entries must be NAME=VERSION",
                             escape_preview(entry));
    }
    auto version = SemanticVersion::parse(entry.substr(equals + 1));
    if (!version) return Status::failure(version.error);
    declaration.capabilities.push_back(CapabilityRef{entry.substr(0, equals), *version});
  }
  return validate_capability_snapshot(declaration);
}

// What the command line says about a local override. The rule it is bound to is known only after
// the site holds policy; everything else is checked before the store is opened.
struct OverrideRequest {
  std::string domain;
  std::string subject;
  std::string text;
  SettingValue value;
  std::string author{"site-operator"};
  std::string reason{"local operating envelope"};
};

Status parse_override(const std::string& text, OverrideRequest& request) {
  const std::size_t equals = text.find('=');
  const std::size_t slash = text.find('/');
  if (slash == std::string::npos || equals == std::string::npos || equals < slash) {
    return Status::failure(ErrorCode::InvalidArgument, "--override must be DOMAIN/SUBJECT=VALUE");
  }
  request.domain = text.substr(0, slash);
  request.subject = text.substr(slash + 1, equals - slash - 1);
  request.text = text.substr(equals + 1);
  const std::size_t digits = request.text.rfind('-', 0) == 0 ? 1 : 0;
  const bool whole_number = request.text.size() > digits &&
                            request.text.find_first_not_of("0123456789", digits) == std::string::npos;
  if (whole_number) {
    errno = 0;
    const long long number = std::strtoll(request.text.c_str(), nullptr, 10);
    if (errno == ERANGE) {
      return Status::failure(ErrorCode::Overflow, "the override value does not fit a 64-bit integer",
                             escape_preview(request.text));
    }
    request.value = SettingValue::integer_value(number);
  } else if (request.text == "true" || request.text == "false") {
    request.value = SettingValue::boolean_value(request.text == "true");
  } else {
    request.value = SettingValue::text_value(request.text);
  }

  // The record a site would register is judged with a binding that stands for the real one.
  LocalOverride probe;
  probe.id.value.bytes.fill(1);
  probe.federation.value = probe.id.value;
  probe.site.value = probe.id.value;
  probe.member.value = probe.id.value;
  probe.target_rule.value = probe.id.value;
  probe.target_bundle.value = probe.id.value;
  probe.target_rule_digest.bytes.fill(1);
  probe.target_bundle_digest.bytes.fill(1);
  probe.target_bundle_generation = Generation{1};
  probe.local_generation = Generation{1};
  probe.domain = request.domain;
  probe.subject = request.subject;
  probe.value = request.value;
  probe.author = request.author;
  probe.reason = request.reason;
  return validate_override(probe);
}

// The compiler's verdict on one override: what the decision trail says about exactly this record.
std::string override_verdict(const EffectivePolicy& policy, OverrideId id) {
  for (const Receipt& receipt : policy.receipts) {
    if (receipt.override_id != id) continue;
    return receipt.kind == ReceiptKind::Overridden ? std::string("applied")
                                                   : "refused:" + receipt.reason_code;
  }
  return "refused:no-effective-entry";
}

JsonValue summarise_effective(const EffectivePolicy& policy) {
  JsonValue by_state = JsonValue::object();
  for (const EffectiveEntry& entry : policy.entries) {
    const std::string state = entry_state_name(entry.state);
    const JsonValue* existing = by_state.find(state);
    const std::int64_t count = existing != nullptr ? existing->as_int() : 0;
    by_state.set_field(state, JsonValue::integer(count + 1));
  }
  // The decision trail behind the effective policy, bounded and newest-first per subject.
  JsonValue::Array decisions;
  for (const Receipt& receipt : policy.receipts) {
    if (decisions.size() >= 24) break;
    decisions.push_back(JsonValue::object({
        {"kind", JsonValue::text(receipt_kind_name(receipt.kind))},
        {"reason_code", JsonValue::text(receipt.reason_code)},
        {"rule", JsonValue::text(receipt.rule.to_string())},
        {"detail", JsonValue::text(cli::clip(receipt.detail, 160))},
    }));
  }
  JsonValue::Array entries;
  for (const EffectiveEntry& entry : policy.entries) {
    JsonValue::Array explanation;
    for (const std::string& line : entry.explanation) explanation.push_back(JsonValue::text(line));
    entries.push_back(JsonValue::object({
        {"subject", JsonValue::text(entry.domain + "/" + entry.subject)},
        {"state", JsonValue::text(entry_state_name(entry.state))},
        {"value", setting_value_to_json(entry.value)},
        {"reason_code", JsonValue::text(entry.reason_code)},
        {"override", JsonValue::text(entry.applied_override.to_string())},
        {"explanation", JsonValue::array(std::move(explanation))},
    }));
  }
  return JsonValue::object({
      {"partitioned", JsonValue::boolean(policy.partitioned)},
      {"global_generation", JsonValue::integer(static_cast<std::int64_t>(policy.global_generation.value))},
      {"local_generation", JsonValue::integer(static_cast<std::int64_t>(policy.local_generation.value))},
      {"rules_considered", JsonValue::integer(static_cast<std::int64_t>(policy.rules_considered))},
      {"rules_applied", JsonValue::integer(static_cast<std::int64_t>(policy.rules_applied))},
      {"rules_withheld", JsonValue::integer(static_cast<std::int64_t>(policy.rules_withheld))},
      {"rules_rejected", JsonValue::integer(static_cast<std::int64_t>(policy.rules_rejected))},
      {"rules_deferred", JsonValue::integer(static_cast<std::int64_t>(policy.rules_deferred))},
      {"rules_revoked", JsonValue::integer(static_cast<std::int64_t>(policy.rules_revoked))},
      {"rules_superseded", JsonValue::integer(static_cast<std::int64_t>(policy.rules_superseded))},
      {"overrides_applied", JsonValue::integer(static_cast<std::int64_t>(policy.overrides_applied))},
      {"overrides_refused", JsonValue::integer(static_cast<std::int64_t>(policy.overrides_refused))},
      {"conflicts", JsonValue::integer(static_cast<std::int64_t>(policy.conflicts.size()))},
      {"entries_by_state", by_state},
      {"entries", JsonValue::array(std::move(entries))},
      {"decisions", JsonValue::array(std::move(decisions))},
      {"digest", JsonValue::text(policy.digest.to_hex())},
  });
}

int run(const std::vector<std::string>& arguments) {
  if (arguments.size() < 2) return usage(2);
  const std::string& command = arguments[1];
  if (command == "help" || command == "--help") return usage(0);
  if (command != "run") return usage(2);
  cli::CommandLine line = cli::parse_command_line(arguments, 2,
                                                  {{"plan", true},
                                                   {"site-index", true},
                                                   {"store", true},
                                                   {"connect", true},
                                                   {"sync-count", true},
                                                   {"seed", true},
                                                   {"capabilities", true},
                                                   {"override", true},
                                                   {"override-reason", true},
                                                   {"override-author", true},
                                                   {"out", true},
                                                   {"json", false}});
  std::uint64_t site_index = 0;
  std::uint64_t sync_count = 1;
  cli::read_number(line, "site-index", 0, limits::kMaxSitesPerFederation, site_index);
  cli::read_number(line, "sync-count", 1, UINT64_MAX, sync_count);
  std::uint64_t seed = 1000 + site_index;
  cli::read_number(line, "seed", 0, UINT64_MAX, seed);
  if (!line.problem.empty()) return fail(line.problem);
  if (!line.has("plan") || !line.has("store") || !line.has("connect")) {
    return fail("run needs --plan FILE --store DIR --connect HOST:PORT");
  }
  std::string host;
  std::uint16_t port = 0;
  if (!parse_endpoint(line.text("connect"), &host, &port)) {
    return fail("connect endpoint must be HOST:PORT");
  }
  SiteCapabilitySnapshot declaration;
  if (line.has("capabilities")) {
    const Status status = parse_capabilities(line.text("capabilities"), declaration);
    if (!status.ok()) return fail("invalid --capabilities: " + status.error.to_string());
  }
  OverrideRequest request;
  if (line.has("override-author")) request.author = line.text("override-author");
  if (line.has("override-reason")) request.reason = line.text("override-reason");
  if (line.has("override")) {
    const Status status = parse_override(line.text("override"), request);
    if (!status.ok()) return fail("invalid override: " + status.error.to_string());
  }
  const std::filesystem::path plan_path = cli::path_of(line.text("plan"));
  const std::filesystem::path store_path = cli::path_of(line.text("store"));
  const std::filesystem::path out_path =
      line.has("out") ? cli::path_of(line.text("out")) : std::filesystem::path();
  if (!out_path.empty() && cli::same_file(out_path, plan_path)) return fail("--out names the plan itself");
  if (!out_path.empty() && cli::is_store_file(store_path, out_path)) {
    return fail("--out names a file of the store itself");
  }
  auto plan = load_plan(plan_path);
  if (!plan) return fail("cannot load plan: " + plan.error.to_string());
  if (site_index >= plan->sites.size()) return fail("site index is out of range");
  const PlanSite& entry = plan->sites[static_cast<std::size_t>(site_index)];

  SiteConfig config;
  config.federation = plan->federation;
  config.member = entry.member;
  config.site = entry.site;
  config.root_member = plan->root_member;
  config.store_directory = store_path;
  config.id_seed = seed;
  config.worker_threads = 1;

  auto runtime = SiteRuntime::open(config);
  if (!runtime) return fail("cannot open the site runtime: " + runtime.error.to_string());
  (*runtime)->set_membership(plan->membership);

  // Capability declaration: what this site actually implements, expressed against the catalog
  // generation it knows. A site that declares nothing is taken at its word and is refused
  // capability-gated policy rather than silently assumed to support it.
  // The declaration is durable: an operator states capabilities once, and a restart does not
  // silently withdraw them. Omitting the flag keeps what the store already holds.
  if (line.has("capabilities")) {
    declaration.catalog_generation = plan->catalog.generation;
    const Status declared = (*runtime)->set_capabilities(declaration);
    if (!declared.ok()) return fail("cannot declare capabilities: " + declared.error.to_string());
  }

  const Status connection = (*runtime)->connect(host, port);

  std::size_t accepted_total = 0;
  std::size_t rejected_total = 0;
  std::size_t syncs = 0;
  // 0 synchronized, 2 the federation was not reachable, 1 it was reachable and a sync failed.
  int outcome = 0;
  if (connection.ok()) {
    for (std::uint64_t i = 0; i < sync_count; ++i) {
      std::size_t accepted = 0;
      std::size_t rejected = 0;
      const Status status = (*runtime)->sync_once(Timestamp{platform::system_now_millis()}, &accepted,
                                                  &rejected);
      if (!status.ok()) {
        std::cerr << "gpf-site: sync failed: " << status.error.to_string() << "\n";
        // A connection that was lost is a partition; an answer that was refused, or a decision that
        // could not be stored, is a failure. Either way nothing was verified with the federation, so
        // the policy is used as in a partition.
        const ErrorCode code = status.error.code;
        const bool lost = !(*runtime)->is_connected() &&
                          (code == ErrorCode::NotConnected || code == ErrorCode::IoError ||
                           code == ErrorCode::Unavailable);
        outcome = lost ? 2 : 1;
        (*runtime)->disconnect("sync failed");
        break;
      }
      accepted_total += accepted;
      rejected_total += rejected;
      ++syncs;
    }
  } else {
    outcome = 2;
    std::cerr << "gpf-site: federation is unreachable; continuing without new global authority: "
              << connection.error.to_string() << "\n";
  }

  // Activation: compile effective policy on the runtime's worker and record the receipts it
  // produced, so the evidence trail matches the decision that was actually made.
  std::size_t activation_receipts = 0;
  auto compiled = (*runtime)->activate(Timestamp{platform::system_now_millis()}, &activation_receipts);
  if (!compiled) return fail("compilation failed: " + compiled.error.to_string());

  std::string override_state = "none";
  if (line.has("override")) {
    const std::string& domain = request.domain;
    const std::string& subject = request.subject;

    // The override must name the delegated authority it uses when the governing rule requires one.
    const EffectiveEntry* governed = compiled->find(domain, subject);
    GrantId authority;
    SettingValue value = request.value;
    if (governed != nullptr) {
      // "95" is a number only where the subject does not hold text.
      if (governed->value.type == SettingValue::Type::Text) value = SettingValue::text_value(request.text);
      const AuthorityLedger ledger = (*runtime)->ledger();
      const AuthorityDecision decision = ledger.evaluate(
          entry.member, AuthorityAction::OverridePolicy, RuleScope::for_sites({entry.site}), domain,
          Timestamp{platform::system_now_millis()}, &plan->membership);
      if (decision.granted()) authority = decision.grant;
    }
    // Each invocation registers a distinct decision, so the identity is drawn from a stream that
    // advances with the wall clock rather than repeating the same override identity every run.
    const std::uint64_t invocation_seed =
        config.id_seed ^ 0xABCDEFull ^ static_cast<std::uint64_t>(platform::system_now_millis());
    IdGenerator ids(invocation_seed);
    // Every override creates the next local generation, which is what tells a newer decision about a
    // subject from the one it replaces.
    const auto generation = (*runtime)->status().local_generation.next();
    if (!generation) return fail("no local generation is left: " + generation.error.to_string());
    auto record = make_override_for_subject(ids, *plan, entry, *compiled, domain, subject,
                                            std::move(value), authority,
                                            request.author, request.reason,
                                            Timestamp{platform::system_now_millis()}, *generation);
    if (!record) {
      // No rule this site holds governs the subject, so there is nothing the override could replace.
      std::cerr << "gpf-site: override is not registered: " << record.error.to_string() << "\n";
      override_state = std::string("refused:") + reasons::kOverrideWithoutBase;
    } else {
      bool accepted = false;
      std::string reason;
      const Status status = (*runtime)->register_override(*record, &accepted, &reason);
      if (!status.ok()) return fail("override registration failed: " + status.error.to_string());
      if (accepted) {
        std::size_t override_receipts = 0;
        auto recompiled =
            (*runtime)->activate(Timestamp{platform::system_now_millis()}, &override_receipts);
        if (!recompiled) return fail("compilation failed: " + recompiled.error.to_string());
        compiled = std::move(recompiled);
        activation_receipts += override_receipts;
        // Registration is not application: the outcome reported here is the compiler's verdict.
        override_state = override_verdict(*compiled, record->id);
      } else {
        override_state = "refused:" + reason;
      }
    }
  }

  // Receipts are reported after activation, so the federation receives the evidence for the
  // decision the site actually made rather than only for the acceptance before it.
  std::size_t reported_total = 0;
  if (outcome == 0) {
    // One report carries a bounded batch. A site whose trail is longer sends the rest as well, or
    // its newest receipts would never leave it.
    std::size_t pending = (*runtime)->status().pending_receipts;
    while (pending > 0) {
      std::size_t reported = 0;
      const Status report = (*runtime)->report_receipts(Timestamp{platform::system_now_millis()}, &reported);
      if (!report.ok()) {
        std::cerr << "gpf-site: receipt report failed: " << report.error.to_string() << "\n";
        break;
      }
      const std::size_t left = (*runtime)->status().pending_receipts;
      if (left >= pending) break;
      reported_total += pending - left;
      pending = left;
    }
  }

  const SiteStatus status = (*runtime)->status();
  JsonValue summary = JsonValue::object({
      {"event", JsonValue::text("site-summary")},
      {"site", JsonValue::text(entry.site.to_string())},
      {"member", JsonValue::text(entry.member.to_string())},
      {"connected", JsonValue::boolean(status.connected)},
      {"partitioned", JsonValue::boolean(status.partitioned)},
      {"syncs", JsonValue::integer(static_cast<std::int64_t>(syncs))},
      {"accepted_bundles", JsonValue::integer(static_cast<std::int64_t>(status.accepted_bundles))},
      {"accepted_this_run", JsonValue::integer(static_cast<std::int64_t>(accepted_total))},
      {"rejected_this_run", JsonValue::integer(static_cast<std::int64_t>(rejected_total))},
      {"applied_global_generation",
       JsonValue::integer(static_cast<std::int64_t>(status.applied_global_generation.value))},
      {"local_generation", JsonValue::integer(static_cast<std::int64_t>(status.local_generation.value))},
      {"store_epoch", JsonValue::integer(static_cast<std::int64_t>(status.store_epoch.value))},
      {"receipts", JsonValue::integer(static_cast<std::int64_t>(status.receipts))},
      {"pending_receipts", JsonValue::integer(static_cast<std::int64_t>(status.pending_receipts))},
      {"reported_receipts", JsonValue::integer(static_cast<std::int64_t>(status.reported_receipts))},
      {"reported_this_run", JsonValue::integer(static_cast<std::int64_t>(reported_total))},
      {"overrides", JsonValue::integer(static_cast<std::int64_t>(status.overrides))},
      {"overrides_refused", JsonValue::integer(static_cast<std::int64_t>(compiled->overrides_refused))},
      {"override_state", JsonValue::text(override_state)},
      {"compilations", JsonValue::integer(static_cast<std::int64_t>(status.compilations))},
      {"stale_compilations", JsonValue::integer(static_cast<std::int64_t>(status.stale_compilations))},
      {"effective", summarise_effective(*compiled)},
  });
  const std::string serialized = summary.dump(true) + "\n";
  if (!out_path.empty()) {
    const Status written = platform::write_file_atomic(out_path, serialized);
    if (!written.ok()) return fail("cannot write summary: " + written.error.to_string());
  }
  if (!cli::print_text(serialized)) return fail("cannot write the summary to standard output");

  const Status shutdown_status = (*runtime)->shutdown();
  if (!shutdown_status.ok()) return fail("shutdown failed: " + shutdown_status.error.to_string());
  return outcome;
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
