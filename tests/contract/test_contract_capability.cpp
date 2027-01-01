// Contract of capability negotiation: unknown, unsupported, too old and stale stay four answers,
// and every declaration that is accepted can be read back.

#include "fixtures.hpp"
#include "test_support.hpp"

#include <cstdint>
#include <string>

using namespace gpf;
using namespace gpf_test;

namespace {

constexpr std::uint64_t kLargestCounter = static_cast<std::uint64_t>(INT64_MAX);

Result<CapabilityCatalog> read_back(const CapabilityCatalog& catalog) {
  auto parsed = JsonValue::parse(capability_catalog_to_json(catalog).dump(true));
  if (!parsed) return Result<CapabilityCatalog>::failure(parsed.error);
  return capability_catalog_from_json(*parsed);
}

Result<CapabilitySnapshot> read_back(const CapabilitySnapshot& snapshot) {
  auto parsed = JsonValue::parse(capability_snapshot_to_json(snapshot).dump(true));
  if (!parsed) return Result<CapabilitySnapshot>::failure(parsed.error);
  return capability_snapshot_from_json(*parsed);
}

std::string outcome(const CapabilityRequirement& requirement, const CapabilitySnapshot& snapshot,
                    const CapabilityCatalog& catalog) {
  return negotiation_outcome_name(negotiate_capability(requirement, snapshot, catalog));
}

}  // namespace

GPF_TEST(capability, site_that_never_declared_anything_is_deferred_not_refused) {
  const CapabilityRequirement requirement{"power.metering", SemanticVersion{2, 0, 0}, false};
  const CapabilityCatalog first = make_catalog(Generation{}, {{"power.metering", SemanticVersion{2, 0, 0}}});
  CHECK_EQ(outcome(requirement, CapabilitySnapshot{}, first), std::string("catalog-stale"));
  const CapabilityCatalog later = make_catalog(Generation{1}, {{"power.metering", SemanticVersion{2, 0, 0}}});
  CHECK_EQ(outcome(requirement, CapabilitySnapshot{}, later), std::string("catalog-stale"));

  // A declaration that lists something and leaves this out is a report of absence.
  const CapabilitySnapshot declared = make_snapshot(Generation{}, {{"cooling.air", SemanticVersion{1, 0, 0}}});
  CHECK_EQ(outcome(requirement, declared, first), std::string("unsupported"));

  SiteFixture fixture;
  Rule rule = make_rule(fixture.ids, "power", "max_kw", int_value(100), RuleClass::Mandatory);
  rule.capability_requirements.push_back(requirement);
  EffectivePolicyInput input = fixture.input();
  input.capability_catalog = first;
  input.capabilities = CapabilitySnapshot{};
  input.accepted_bundles.push_back(
      fixture.global_bundle({rule}, Generation{1}, StalenessPolicy::require_fresh(), Timestamp{0},
                            SemanticVersion{1, 0, 0}, Generation{}));
  auto compiled = compile_effective_policy(input);
  REQUIRE(compiled.ok());
  const EffectiveEntry* entry = compiled->find("power", "max_kw");
  REQUIRE(entry != nullptr);
  CHECK_EQ(std::string(entry_state_name(entry->state)), std::string("indeterminate"));
}

GPF_TEST(capability, every_version_that_is_accepted_can_be_read_back) {
  const SemanticVersion largest{UINT32_MAX, UINT32_MAX, UINT32_MAX};
  const CapabilityCatalog catalog = make_catalog(Generation{1}, {{"power.metering", largest}});
  REQUIRE(validate_capability_catalog(catalog).ok());
  auto restored_catalog = read_back(catalog);
  REQUIRE(restored_catalog.ok());
  CHECK(restored_catalog->capabilities == catalog.capabilities);
  const CapabilitySnapshot snapshot = make_snapshot(Generation{1}, {{"power.metering", largest}});
  REQUIRE(validate_capability_snapshot(snapshot).ok());
  auto restored_snapshot = read_back(snapshot);
  REQUIRE(restored_snapshot.ok());
  CHECK(restored_snapshot->capabilities == snapshot.capabilities);
}

GPF_TEST(capability, generation_no_reader_accepts_is_refused) {
  CHECK(read_back(make_catalog(Generation{kLargestCounter}, {})).ok());
  CHECK(read_back(make_snapshot(Generation{kLargestCounter}, {})).ok());
  const Status catalog = validate_capability_catalog(make_catalog(Generation{kLargestCounter + 1}, {}));
  CHECK_EQ(std::string(error_code_name(catalog.error.code)), std::string("overflow"));
  const Status snapshot = validate_capability_snapshot(make_snapshot(Generation{kLargestCounter + 1}, {}));
  CHECK_EQ(std::string(error_code_name(snapshot.error.code)), std::string("overflow"));
}

// Control: the four answers at their borders.
GPF_TEST(capability, unknown_unsupported_too_old_and_stale_stay_distinct) {
  const CapabilityCatalog catalog = make_catalog(Generation{5}, {{"power.metering", SemanticVersion{2, 1, 3}}});
  const CapabilityRequirement exact{"power.metering", SemanticVersion{2, 1, 3}, false};
  const CapabilityRequirement unknown{"power.meterin", SemanticVersion{1, 0, 0}, false};
  const CapabilitySnapshot equal = make_snapshot(Generation{5}, {{"power.metering", SemanticVersion{2, 1, 3}}});
  const CapabilitySnapshot older = make_snapshot(Generation{5}, {{"power.metering", SemanticVersion{2, 1, 2}}});
  CHECK_EQ(outcome(exact, equal, catalog), std::string("satisfied"));
  CHECK_EQ(outcome(exact, older, catalog), std::string("version-mismatch"));
  CHECK_EQ(outcome(exact, make_snapshot(Generation{5}, {}), catalog), std::string("unsupported"));
  CHECK_EQ(outcome(exact, make_snapshot(Generation{4}, {}), catalog), std::string("catalog-stale"));
  CHECK_EQ(outcome(unknown, equal, catalog), std::string("unknown"));
  CHECK_EQ(outcome(exact, equal, CapabilityCatalog{}), std::string("unknown"));
}
