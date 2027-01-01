// Global Policy Federation — benchmarks.
//
// Every number printed here was measured on the machine that ran the binary. Nothing is
// extrapolated, modeled, or estimated, and no before/after comparison is published unless both
// sides were measured in the same run. Each result is labelled:
//
//   REAL    measured end to end in this process on this host
//   DURABLE measured including the platform flush, so it is a durability cost, not CPU cost

#include "gpf/effective.hpp"
#include "gpf/plan.hpp"
#include "gpf/platform.hpp"
#include "gpf/protocol.hpp"
#include "gpf/store.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

using namespace gpf;
using Clock = std::chrono::steady_clock;

namespace {

struct Measurement {
  std::string name;
  std::string label;
  std::size_t iterations{0};
  double mean_us{0.0};
  double median_us{0.0};
  double p95_us{0.0};
  double min_us{0.0};
  double ops_per_second{0.0};
  std::string notes;
};

std::string json_escape_simple(const std::string& text) { return json_escape(text); }

template <class Operation>
Measurement measure(const std::string& name, const std::string& label, std::size_t iterations,
                    Operation operation, const std::string& notes = {}) {
  std::vector<double> samples;
  samples.reserve(iterations);
  // Warm-up is untimed so the first allocation and page faults do not distort the sample set.
  // Every operation reports whether it did its work: the time of a refusal is not a measurement.
  if (!operation()) throw std::runtime_error(name + " failed");
  for (std::size_t i = 0; i < iterations; ++i) {
    const Clock::time_point start = Clock::now();
    const bool done = operation();
    const Clock::time_point end = Clock::now();
    if (!done) throw std::runtime_error(name + " failed");
    samples.push_back(std::chrono::duration<double, std::micro>(end - start).count());
  }
  std::sort(samples.begin(), samples.end());
  Measurement result;
  result.name = name;
  result.label = label;
  result.iterations = iterations;
  result.min_us = samples.front();
  // Nearest rank: of 20 samples the 95th percentile is the 19th, not the largest one.
  const std::size_t middle = samples.size() / 2;
  result.median_us =
      samples.size() % 2 == 1 ? samples[middle] : (samples[middle - 1] + samples[middle]) / 2.0;
  result.p95_us = samples[(samples.size() * 95 + 99) / 100 - 1];
  double total = 0.0;
  for (double sample : samples) total += sample;
  result.mean_us = total / static_cast<double>(samples.size());
  result.ops_per_second = result.mean_us > 0.0 ? 1000000.0 / result.mean_us : 0.0;
  result.notes = notes;
  return result;
}

void report(const Measurement& measurement) {
  // json_escape already returns a quoted string, so it is inserted without extra quotes.
  std::printf(
      "{\"benchmark\":%s,\"evidence\":\"%s\",\"iterations\":%zu,\"mean_us\":%.3f,"
      "\"median_us\":%.3f,\"p95_us\":%.3f,\"min_us\":%.3f,\"operations_per_second\":%.1f,"
      "\"notes\":%s}\n",
      json_escape_simple(measurement.name).c_str(), measurement.label.c_str(), measurement.iterations,
      measurement.mean_us, measurement.median_us, measurement.p95_us, measurement.min_us,
      measurement.ops_per_second, json_escape_simple(measurement.notes).c_str());
  std::fflush(stdout);
}

// Builds a synthetic multi-site policy set with distinct subjects per publisher so the set is
// valid rather than internally contradictory.
std::vector<PolicyBundle> synthetic_bundles(IdGenerator& ids, FederationId federation,
                                            std::size_t publishers, std::size_t bundles_each,
                                            std::size_t rules_each, Timestamp now) {
  std::vector<PolicyBundle> bundles;
  for (std::size_t publisher = 0; publisher < publishers; ++publisher) {
    MemberId issuer;
    issuer.value = ids.next();
    for (std::size_t index = 0; index < bundles_each; ++index) {
      std::vector<Rule> rules;
      for (std::size_t rule_index = 0; rule_index < rules_each; ++rule_index) {
        Rule rule;
        rule.id.value = ids.next();
        rule.version = SemanticVersion{1, 0, 0};
        rule.domain = "domain" + std::to_string(rule_index % 8);
        rule.subject = "subject_" + std::to_string(publisher) + "_" + std::to_string(rule_index);
        rule.rule_class = rule_index % 3 == 0 ? RuleClass::Mandatory : RuleClass::Default;
        rule.precedence = rule.rule_class == RuleClass::Mandatory ? 1u : 0u;
        rule.scope = RuleScope::federation();
        rule.value = SettingValue::integer_value(static_cast<std::int64_t>(rule_index));
        if (rule.rule_class == RuleClass::Mandatory) {
          rule.override_permission = index == 0 ? OverridePermission::Allowed
                                                : OverridePermission::AllowedWithAuthority;
        }
        rules.push_back(std::move(rule));
      }
      PolicyBundle bundle;
      bundle.id.value = ids.next();
      bundle.federation = federation;
      bundle.global_generation = Generation{index + 1};
      bundle.issuer_member = issuer;
      bundle.scope = RuleScope::federation();
      bundle.issued_at = now;
      bundle.effective_from = now;
      bundle.required_runtime = SemanticVersion{1, 0, 0};
      bundle.capability_catalog_generation = Generation{1};
      bundle.staleness = StalenessPolicy::require_fresh();
      bundle.rules = std::move(rules);
      ProvenanceEntry entry;
      entry.actor = "benchmark";
      entry.member = issuer;
      entry.generation = bundle.global_generation;
      entry.at = now;
      entry.note = "benchmark publication";
      entry.entry_digest = *compute_provenance_digest(entry);
      bundle.provenance.push_back(entry);
      normalize_bundle(bundle);
      (void)seal_bundle(bundle);
      bundles.push_back(std::move(bundle));
    }
  }
  return bundles;
}

// The scale multiplies publishers, bundles and rules, and a bundle holds a bounded number of rules.
constexpr std::size_t kMaxScale = limits::kMaxRulesPerBundle / 64;

bool parse_scale(const std::string& argument, std::size_t& scale) {
  const std::string prefix = "--scale=";
  if (argument.rfind(prefix, 0) != 0 || argument.size() == prefix.size()) return false;
  std::size_t value = 0;
  for (const char c : argument.substr(prefix.size())) {
    if (c < '0' || c > '9') return false;
    value = value * 10 + static_cast<std::size_t>(c - '0');
    if (value > kMaxScale) return false;
  }
  scale = value;
  return value != 0;
}

// The store of the durable benchmarks, removed however the run ends.
struct TemporaryDirectory {
  std::filesystem::path path;
  explicit TemporaryDirectory(std::filesystem::path directory) : path(std::move(directory)) {
    std::error_code error;
    std::filesystem::remove_all(path, error);
  }
  ~TemporaryDirectory() {
    std::error_code error;
    std::filesystem::remove_all(path, error);
  }
  TemporaryDirectory(const TemporaryDirectory&) = delete;
  TemporaryDirectory& operator=(const TemporaryDirectory&) = delete;
};

int run(int argc, char** argv) {
  std::size_t scale = 1;
  for (int i = 1; i < argc; ++i) {
    const std::string argument = argv[i];
    if (i > 1 || !parse_scale(argument, scale)) {
      std::fprintf(stderr, "gpf_benchmarks: cannot use '%s'; usage: gpf_benchmarks [--scale=N], N from 1 to %zu\n",
                   argument.c_str(), kMaxScale);
      return 1;
    }
  }

  const Timestamp now{platform::system_now_millis()};
  IdGenerator ids(20260101);
  FederationId federation;
  federation.value = ids.next();
  MemberId member;
  member.value = ids.next();
  SiteId site;
  site.value = ids.next();

  const std::size_t publishers = 4 * scale;
  const std::size_t bundles_each = 8 * scale;
  const std::size_t rules_each = 64 * scale;
  std::vector<PolicyBundle> bundles =
      synthetic_bundles(ids, federation, publishers, bundles_each, rules_each, now);
  std::size_t total_rules = 0;
  for (const PolicyBundle& bundle : bundles) total_rules += bundle.rules.size();

  std::printf(
      "{\"benchmark\":\"workload\",\"evidence\":\"REAL\",\"publishers\":%zu,\"bundles\":%zu,"
      "\"rules_per_bundle\":%zu,\"total_rules\":%zu,\"note\":\"synthetic multi-site policy set generated in process\"}\n",
      publishers, bundles.size(), rules_each, total_rules);
  std::fflush(stdout);

  // ---- Canonical sealing and verification -------------------------------------------------
  {
    PolicyBundle target = bundles.front();
    report(measure("bundle.seal", "REAL", 200, [&] {
      PolicyBundle copy = target;
      return seal_bundle(copy).ok();
    }, "canonical encoding and SHA-256 over " + std::to_string(rules_each) + " rules"));
  }
  {
    const PolicyBundle& target = bundles.front();
    report(measure("bundle.verify", "REAL", 200, [&] { return verify_bundle(target).ok(); },
                   "integrity and compatibility digest verification"));
  }

  // ---- Effective policy compilation -------------------------------------------------------
  {
    EffectivePolicyInput input;
    input.federation = federation;
    input.member = member;
    input.site = site;
    input.now = now;
    input.accepted_bundles = bundles;
    input.runtime_version = SemanticVersion{1, 0, 0};
    auto compiled = compile_effective_policy(input);
    if (!compiled.ok()) {
      std::fprintf(stderr, "compilation failed: %s\n", compiled.error.to_string().c_str());
      return 1;
    }
    std::printf(
        "{\"benchmark\":\"compile.result\",\"evidence\":\"REAL\",\"entries\":%zu,\"conflicts\":%zu,"
        "\"rules_considered\":%zu,\"conflicts_contained\":%zu}\n",
        compiled->entries.size(), compiled->conflicts.size(), compiled->rules_considered,
        compiled->conflicts.size());
    std::fflush(stdout);
    report(measure("effective.compile", "REAL", 50,
                   [&] { return compile_effective_policy(input).ok(); },
                   "full compile of the synthetic set for one site, verifying every bundle"));
    EffectivePolicyInput trusted = input;
    trusted.verify_bundle_integrity = false;
    report(measure("effective.compile_preverified", "REAL", 50,
                   [&] { return compile_effective_policy(trusted).ok(); },
                   "same compile with bundles already verified at acceptance"));
  }
  {
    // Reconciliation-shaped work: the same compile path with older generations present, which is
    // what a site does after reconnecting.
    EffectivePolicyInput input;
    input.federation = federation;
    input.member = member;
    input.site = site;
    input.now = now;
    input.accepted_bundles = bundles;
    input.runtime_version = SemanticVersion{1, 0, 0};
    input.partitioned = true;
    input.last_contact_at = Timestamp{now.ms - 1000};
    report(measure("effective.compile_partitioned", "REAL", 25,
                   [&] { return compile_effective_policy(input).ok(); },
                   "compile while the federation is unreachable"));
  }

  // ---- Canonical serialization ------------------------------------------------------------
  {
    const std::string dumped = bundle_to_json(bundles.front()).dump(true);
    report(measure("bundle.json.encode", "REAL", 500,
                   [&] { return !bundle_to_json(bundles.front()).dump(true).empty(); },
                   "canonical JSON of one bundle (" + std::to_string(dumped.size()) + " bytes)"));
    report(measure("bundle.json.decode", "REAL", 500,
                   [&] {
                     const auto parsed = JsonValue::parse(dumped);
                     return parsed.ok() && bundle_from_json(*parsed).ok();
                   },
                   "parse and validate one bundle document"));
  }

  // ---- Wire protocol ---------------------------------------------------------------
  {
    SyncResponseMessage response;
    response.bundles = bundles;
    Envelope envelope = make_envelope(MessageType::SyncResponse, SequenceNumber{1},
                                      sync_response_to_json(response));
    std::string frame = encode_frame(envelope);
    // A larger scale produces more policy than one frame may carry. What is measured is a frame a
    // peer accepts, so bundles are left out until it is one.
    while (response.bundles.size() > 1 && !decode_frame(frame).ok()) {
      response.bundles.resize(response.bundles.size() / 2);
      envelope = make_envelope(MessageType::SyncResponse, SequenceNumber{1}, sync_response_to_json(response));
      frame = encode_frame(envelope);
    }
    report(measure("protocol.encode", "REAL", 200, [&] { return encode_frame(envelope).size() == frame.size(); },
                   "frame of " + std::to_string(frame.size()) + " bytes with " +
                       std::to_string(response.bundles.size()) + " bundles"));
    report(measure("protocol.decode", "REAL", 200, [&] { return decode_frame(frame).ok(); },
                   "decode and validate the same frame"));
    report(measure("protocol.roundtrip", "REAL", 200, [&] {
                     auto decoded = decode_frame(frame);
                     return decoded.ok() && sync_response_from_json(decoded->body).ok();
                   },
                   "frame decode plus message body validation"));
  }

  // ---- Durable store ----------------------------------------------------------------------
  {
    const std::filesystem::path directory =
        std::filesystem::temp_directory_path() / ("gpf-bench-store-" + std::to_string(now.ms));
    const TemporaryDirectory cleanup(directory);
    StoreOpenOptions options;
    options.directory = directory;
    options.identity.federation = federation;
    options.identity.member = member;
    options.identity.site = site;
    options.identity.created_at = now;
    auto store = DurableStore::open(options);
    if (!store.ok()) {
      std::fprintf(stderr, "store open failed: %s\n", store.error.to_string().c_str());
      return 1;
    }
    const std::size_t appends = 200;
    // A descriptor of this store, which is a record a replay accepts.
    const std::string descriptor =
        JsonValue::object({{"store_id", JsonValue::text(store->identity().id.to_string())}}).dump(true);
    report(measure("store.append", "DURABLE", appends,
                   [&] { return store->append(StoreRecordKind::SiteDescriptor, descriptor, now).ok(); },
                   "one record per iteration, flushed to stable storage before returning"));
    store->close();
    auto reopened = DurableStore::open(options);
    if (!reopened.ok()) {
      std::fprintf(stderr, "store reopen failed: %s\n", reopened.error.to_string().c_str());
      return 1;
    }
    const std::vector<StoreRecord> records = reopened->records();
    report(measure("store.replay", "REAL", 20,
                   [&] { return replay_records(reopened->identity(), records).ok(); },
                   "replay of " + std::to_string(records.size()) + " records into site state"));
    report(measure("store.open_recovery", "REAL", 20,
                   [&] {
                     auto again = DurableStore::open(options);
                     return again.ok() && again->close().ok();
                   },
                   "full open, recovery classification and epoch fencing"));
    reopened->close();
  }

  std::printf("{\"benchmark\":\"complete\",\"evidence\":\"REAL\",\"scale\":%zu}\n", scale);
  if (std::fflush(stdout) != 0 || std::ferror(stdout) != 0) {
    std::fprintf(stderr, "gpf_benchmarks: cannot write the results to standard output\n");
    return 1;
  }
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  try {
    return run(argc, argv);
  } catch (const std::exception& error) {
    std::fprintf(stderr, "gpf_benchmarks: %s\n", error.what());
    return 1;
  }
}
