// Contract of the policy data model: what is sealed can be read back, a digest covers every field
// and depends on nothing else, and a bundle is refused only for what it really says.

#include "fixtures.hpp"
#include "test_support.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

using namespace gpf;
using namespace gpf_test;

namespace {

constexpr std::uint64_t kLargestCounter = static_cast<std::uint64_t>(INT64_MAX);

// The bundle as another process reads it: through its JSON text.
Result<PolicyBundle> read_back(const PolicyBundle& bundle) {
  auto parsed = JsonValue::parse(bundle_to_json(bundle).dump(true));
  if (!parsed) return Result<PolicyBundle>::failure(parsed.error);
  return bundle_from_json(*parsed);
}

Result<LocalOverride> read_back(const LocalOverride& record) {
  auto parsed = JsonValue::parse(override_to_json(record).dump(true));
  if (!parsed) return Result<LocalOverride>::failure(parsed.error);
  return override_from_json(*parsed);
}

std::string code_of(const Status& status) { return error_code_name(status.error.code); }

void rechain(PolicyBundle& bundle) {
  Digest previous{};
  for (ProvenanceEntry& entry : bundle.provenance) {
    entry.previous = previous;
    entry.entry_digest = *compute_provenance_digest(entry);
    previous = entry.entry_digest;
  }
}

// A sealed bundle with one entry in its provenance chain and one rule.
PolicyBundle small_bundle(IdGenerator& ids) {
  std::vector<Rule> rules{make_rule(ids, "power", "max_kw", int_value(100), RuleClass::Mandatory)};
  return make_bundle(ids, make_federation(ids), make_member(ids), Generation{1}, std::move(rules), at(kDay));
}

// Many rules that require three capabilities in five versions each.
PolicyBundle bundle_with_mixed_requirements(IdGenerator& ids, std::size_t count) {
  const char* names[] = {"power.metering", "cooling.liquid", "cooling.air"};
  std::vector<Rule> rules;
  for (std::size_t i = 0; i < count; ++i) {
    Rule rule = make_rule(ids, "power", "limit_" + std::to_string(i), int_value(1), RuleClass::Mandatory);
    const Id128 chance = ids.next();
    const std::uint32_t minor = static_cast<std::uint32_t>(chance.bytes[0] % 5);
    rule.capability_requirements.push_back(
        CapabilityRequirement{names[chance.bytes[1] % 3], SemanticVersion{2, minor, 0}, false});
    rules.push_back(std::move(rule));
  }
  return make_bundle(ids, make_federation(ids), make_member(ids), Generation{1}, std::move(rules), at(kDay));
}

bool name_less(const CapabilityRequirement& a, const CapabilityRequirement& b) {
  return a.capability < b.capability;
}

std::vector<CapabilityRequirement> requirements_of(const PolicyBundle& bundle) {
  std::vector<CapabilityRequirement> out;
  for (const Rule& rule : bundle.rules) out.push_back(rule.capability_requirements.front());
  return out;
}

Digest digest_of_surface(const PolicyBundle& bundle, const std::vector<CapabilityRequirement>& sorted) {
  std::vector<CapabilityRequirement> requirements;
  for (const CapabilityRequirement& requirement : sorted) {
    if (requirements.empty() || !(requirements.back() == requirement)) requirements.push_back(requirement);
  }
  CanonicalWriter writer;
  writer.tag("gpf.bundle.compatibility.v1");
  writer.str(bundle.required_runtime.to_string());
  writer.u64(bundle.capability_catalog_generation.value);
  writer.u64(static_cast<std::uint64_t>(requirements.size()));
  for (const CapabilityRequirement& requirement : requirements) {
    writer.str(requirement.capability);
    writer.u32(requirement.min_version.major).u32(requirement.min_version.minor).u32(requirement.min_version.patch);
    writer.boolean(requirement.optional);
  }
  std::vector<std::string> surface;
  for (const Rule& rule : bundle.rules) {
    surface.push_back(rule.key() + "@" + std::to_string(rule.version.major));
  }
  std::sort(surface.begin(), surface.end());
  writer.u64(static_cast<std::uint64_t>(surface.size()));
  for (const std::string& entry : surface) writer.str(entry);
  return writer.digest();
}

}  // namespace

GPF_TEST(policy, republication_with_targets_in_another_order_is_the_same_publication) {
  IdGenerator ids(101);
  std::vector<MemberId> members{make_member(ids), make_member(ids), make_member(ids)};
  std::sort(members.begin(), members.end());
  std::reverse(members.begin(), members.end());

  PolicyBundle authored = small_bundle(ids);
  authored.scope = RuleScope::for_members(members);
  authored.rules[0].scope = RuleScope::for_members({members[0], members[1]});
  PolicyBundle published = authored;
  published.global_generation = Generation{7};
  REQUIRE(seal_bundle(published).ok());
  REQUIRE(verify_bundle(published).ok());
  CHECK(*compute_bundle_content_digest(published) == *compute_bundle_content_digest(authored));

  PolicyBundle narrower = authored;
  narrower.scope.members.pop_back();
  CHECK(!(*compute_bundle_content_digest(narrower) == *compute_bundle_content_digest(authored)));
}

GPF_TEST(policy, compatibility_digest_does_not_depend_on_the_order_of_the_rules) {
  IdGenerator ids(102);
  const PolicyBundle bundle = bundle_with_mixed_requirements(ids, 12);
  PolicyBundle reversed = bundle;
  std::reverse(reversed.rules.begin(), reversed.rules.end());
  CHECK(*compute_bundle_integrity_digest(reversed) == *compute_bundle_integrity_digest(bundle));
  CHECK(*compute_bundle_compatibility_digest(reversed) == *compute_bundle_compatibility_digest(bundle));
  CHECK(verify_bundle(reversed).ok());
}

GPF_TEST(policy, compatibility_digest_does_not_depend_on_the_sort_of_the_standard_library) {
  IdGenerator ids(103);
  const PolicyBundle bundle = bundle_with_mixed_requirements(ids, 300);
  std::vector<CapabilityRequirement> in_order = requirements_of(bundle);
  std::stable_sort(in_order.begin(), in_order.end(), name_less);
  CHECK(bundle.compatibility_digest == digest_of_surface(bundle, in_order));
  CHECK(verify_bundle(bundle).ok());
}

// Control: the first release sorted the same list with std::sort.
GPF_TEST(policy, bundle_sealed_by_the_first_release_stays_readable) {
  IdGenerator ids(104);
  PolicyBundle bundle = bundle_with_mixed_requirements(ids, 300);
  std::vector<CapabilityRequirement> unstable = requirements_of(bundle);
  std::sort(unstable.begin(), unstable.end(), name_less);
  bundle.compatibility_digest = digest_of_surface(bundle, unstable);
  CHECK(read_back(bundle).ok());
  bundle.compatibility_digest.bytes[0] ^= 1u;
  CHECK_EQ(code_of(verify_bundle(bundle)), std::string("integrity-failure"));
}

GPF_TEST(policy, every_version_that_can_be_sealed_can_be_read_back) {
  IdGenerator ids(105);
  PolicyBundle bundle = small_bundle(ids);
  bundle.rules[0].version = SemanticVersion{1, UINT32_MAX, 1000000000u};
  bundle.rules[0].capability_requirements.push_back(
      CapabilityRequirement{"power.metering", SemanticVersion{UINT32_MAX, 0, 0}, false});
  REQUIRE(seal_bundle(bundle).ok());
  REQUIRE(verify_bundle(bundle).ok());
  auto restored = read_back(bundle);
  if (!restored.ok()) NOTE(restored.error.to_string());
  REQUIRE(restored.ok());
  CHECK(restored->rules[0].version == bundle.rules[0].version);
  CHECK(!SemanticVersion::parse("1.4294967296.0").ok());
  CHECK(!SemanticVersion::parse("1.9999999999.0").ok());
  CHECK(!SemanticVersion::parse("1.00000000001.0").ok());
}

GPF_TEST(policy, generation_no_reader_accepts_is_refused_in_a_bundle) {
  IdGenerator ids(106);
  const PolicyBundle sealed = small_bundle(ids);

  PolicyBundle largest = sealed;
  largest.global_generation = Generation{kLargestCounter};
  largest.capability_catalog_generation = Generation{kLargestCounter};
  largest.provenance[0].generation = Generation{kLargestCounter};
  largest.provenance[0].authority_epoch = Epoch{kLargestCounter};
  rechain(largest);
  REQUIRE(seal_bundle(largest).ok());
  CHECK(verify_bundle(largest).ok());
  CHECK(read_back(largest).ok());

  std::vector<PolicyBundle> beyond(4, sealed);
  beyond[0].global_generation = Generation{kLargestCounter + 1};
  beyond[1].capability_catalog_generation = Generation{kLargestCounter + 1};
  beyond[2].provenance[0].generation = Generation{kLargestCounter + 1};
  beyond[3].provenance[0].authority_epoch = Epoch{kLargestCounter + 1};
  for (PolicyBundle& bundle : beyond) {
    rechain(bundle);
    REQUIRE(seal_bundle(bundle).ok());
    CHECK_EQ(code_of(verify_bundle(bundle)), std::string("overflow"));
    CHECK(!read_back(bundle).ok());
  }
}

GPF_TEST(policy, generation_no_reader_accepts_is_refused_in_an_override) {
  IdGenerator ids(107);
  const PolicyBundle bundle = small_bundle(ids);
  const SiteId site = make_site(ids);
  LocalOverride record = make_override(ids, bundle.federation, bundle.issuer_member, site, bundle.rules[0],
                                       bundle, Generation{kLargestCounter}, int_value(90), "operator", "limit");
  CHECK(validate_override(record).ok());
  CHECK(read_back(record).ok());

  LocalOverride local = record;
  local.local_generation = Generation{kLargestCounter + 1};
  REQUIRE(seal_override(local).ok());
  CHECK_EQ(code_of(validate_override(local)), std::string("overflow"));
  LocalOverride target = record;
  target.target_bundle_generation = Generation{kLargestCounter + 1};
  REQUIRE(seal_override(target).ok());
  CHECK_EQ(code_of(validate_override(target)), std::string("overflow"));
}

GPF_TEST(policy, provenance_note_no_reader_accepts_is_refused) {
  IdGenerator ids(108);
  PolicyBundle bundle = small_bundle(ids);
  bundle.provenance[0].note.assign(limits::kMaxJsonStringBytes, 'n');
  rechain(bundle);
  REQUIRE(seal_bundle(bundle).ok());
  CHECK(verify_bundle(bundle).ok());
  CHECK(read_back(bundle).ok());

  bundle.provenance[0].note.push_back('n');
  rechain(bundle);
  REQUIRE(seal_bundle(bundle).ok());
  CHECK_EQ(code_of(verify_bundle(bundle)), std::string("too-large"));
}

GPF_TEST(policy, bundle_with_more_values_than_can_be_read_back_is_refused) {
  IdGenerator ids(109);
  std::vector<Rule> rules;
  for (std::size_t i = 0; i < limits::kMaxRulesPerBundle; ++i) {
    Rule rule = make_rule(ids, "power", "s" + std::to_string(i), bool_value(true));
    for (int c = 0; c < 10; ++c) {
      rule.capability_requirements.push_back(
          CapabilityRequirement{"c" + std::to_string(c), SemanticVersion{1, 0, 0}, false});
    }
    rules.push_back(std::move(rule));
  }
  PolicyBundle bundle = make_bundle(ids, make_federation(ids), make_member(ids), Generation{1},
                                    std::move(rules), at(kDay));
  CHECK(verify_bundle(bundle).ok());
  CHECK(read_back(bundle).ok());

  for (Rule& rule : bundle.rules) {
    rule.capability_requirements.push_back(CapabilityRequirement{"d", SemanticVersion{1, 0, 0}, false});
  }
  REQUIRE(seal_bundle(bundle).ok());
  CHECK_EQ(code_of(verify_bundle(bundle)), std::string("too-large"));
}

GPF_TEST(policy, rules_of_different_domains_do_not_contradict_each_other) {
  IdGenerator ids(110);
  std::vector<Rule> rules;
  rules.push_back(make_rule(ids, "power/rack", "limit", int_value(1), RuleClass::Mandatory));
  rules.push_back(make_rule(ids, "power", "rack/limit", int_value(2), RuleClass::Mandatory));
  const PolicyBundle bundle = make_bundle(ids, make_federation(ids), make_member(ids), Generation{1},
                                          std::move(rules), at(kDay));
  const Status status = verify_bundle(bundle);
  if (!status.ok()) NOTE(status.error.to_string());
  CHECK(status.ok());
}

GPF_TEST(policy, mandatory_rule_that_states_no_override_permission_prohibits_overrides) {
  IdGenerator ids(111);
  const Rule rule = make_rule(ids, "power", "max_kw", int_value(100), RuleClass::Mandatory);
  const JsonValue full = rule_to_json(rule);
  JsonValue::Object fields;
  for (const auto& field : full.object_items()) {
    if (field.first != "override") fields.push_back(field);
  }
  auto silent = rule_from_json(JsonValue::object(std::move(fields)));
  REQUIRE(silent.ok());
  CHECK_EQ(std::string(override_permission_name(silent->override_permission)), std::string("prohibited"));
  auto stated = rule_from_json(full);
  REQUIRE(stated.ok());
  CHECK_EQ(std::string(override_permission_name(stated->override_permission)), std::string("allowed"));
}

// Control: every authoritative field of a rule, a bundle and an override is part of its digest.
GPF_TEST(policy, every_authoritative_field_changes_the_digest) {
  IdGenerator ids(112);
  const Rule rule = make_rule(ids, "power", "max_kw", int_value(1), RuleClass::Mandatory);
  std::vector<Rule> rules(17, rule);
  rules[1].id = make_rule_id(ids);
  rules[2].version.patch = 1;
  rules[3].domain = "powe";
  rules[3].subject = "rmax_kw";
  rules[4].subject = "min_kw";
  rules[5].rule_class = RuleClass::Default;
  rules[6].precedence = 1;
  rules[7].scope = RuleScope::for_sites({make_site(ids)});
  rules[8].value = text_value("1");
  rules[9].value = bool_value(true);
  rules[10].capability_requirements.push_back(CapabilityRequirement{"a", SemanticVersion{1, 0, 0}, false});
  rules[11].capability_requirements.push_back(CapabilityRequirement{"a", SemanticVersion{1, 0, 0}, true});
  rules[12].override_permission = OverridePermission::Prohibited;
  rules[13].staleness = StalenessPolicy::allow_last_known_valid(kHour);
  rules[14].effective_from = at(1);
  rules[15].expires_at = at(1);
  rules[16].rationale = "why";
  std::vector<Digest> rule_digests;
  for (const Rule& changed : rules) rule_digests.push_back(*compute_rule_digest(changed));
  std::sort(rule_digests.begin(), rule_digests.end());
  CHECK(std::adjacent_find(rule_digests.begin(), rule_digests.end()) == rule_digests.end());

  const PolicyBundle bundle = small_bundle(ids);
  std::vector<PolicyBundle> bundles(14, bundle);
  bundles[1].id = make_bundle_id(ids);
  bundles[2].federation = make_federation(ids);
  bundles[3].global_generation = Generation{2};
  bundles[4].issuer_member = make_member(ids);
  bundles[5].scope = RuleScope::for_members({make_member(ids)});
  bundles[6].issued_at = at(1);
  bundles[7].effective_from = at(1);
  bundles[8].expires_at = at(1);
  bundles[9].required_runtime.minor = 1;
  bundles[10].capability_catalog_generation = Generation{2};
  bundles[11].staleness = StalenessPolicy::allow_last_known_valid(kHour);
  bundles[12].rules[0].value = int_value(101);
  bundles[13].provenance[0].note = "another note";
  rechain(bundles[13]);
  std::vector<Digest> integrity;
  std::vector<Digest> content;
  for (const PolicyBundle& changed : bundles) {
    integrity.push_back(*compute_bundle_integrity_digest(changed));
    content.push_back(*compute_bundle_content_digest(changed));
  }
  CHECK(content[3] == content[0]);  // the generation is assigned, not authored
  content.erase(content.begin() + 3);
  std::sort(integrity.begin(), integrity.end());
  std::sort(content.begin(), content.end());
  CHECK(std::adjacent_find(integrity.begin(), integrity.end()) == integrity.end());
  CHECK(std::adjacent_find(content.begin(), content.end()) == content.end());

  const LocalOverride record = make_override(ids, bundle.federation, bundle.issuer_member, make_site(ids),
                                             bundle.rules[0], bundle, Generation{1}, int_value(1), "a", "b");
  std::vector<LocalOverride> records(18, record);
  records[1].id = make_override_id(ids);
  records[2].federation = make_federation(ids);
  records[3].site = make_site(ids);
  records[4].member = make_member(ids);
  records[5].subject = "min_kw";
  records[6].target_rule = make_rule_id(ids);
  records[7].target_rule_digest.bytes[0] ^= 1u;
  records[8].target_bundle = make_bundle_id(ids);
  records[9].target_bundle_generation = Generation{2};
  records[10].target_bundle_digest.bytes[0] ^= 1u;
  records[11].local_generation = Generation{2};
  records[12].value = text_value("1");
  records[13].authority = make_grant_id(ids);
  records[14].author = "ab";
  records[14].reason = "";
  records[15].reason = "c";
  records[16].created_at = at(1);
  records[17].expires_at = at(1);
  std::vector<Digest> override_digests;
  for (const LocalOverride& changed : records) override_digests.push_back(*compute_override_digest(changed));
  std::sort(override_digests.begin(), override_digests.end());
  CHECK(std::adjacent_find(override_digests.begin(), override_digests.end()) == override_digests.end());
}

// Control: the provenance chain is verified, not trusted.
GPF_TEST(policy, damaged_provenance_chain_is_refused) {
  IdGenerator ids(113);
  PolicyBundle bundle = small_bundle(ids);
  for (int i = 0; i < 2; ++i) {
    ProvenanceEntry entry = bundle.provenance[0];
    entry.note = "amendment " + std::to_string(i);
    bundle.provenance.push_back(entry);
  }
  rechain(bundle);
  REQUIRE(seal_bundle(bundle).ok());
  REQUIRE(read_back(bundle).ok());

  std::vector<PolicyBundle> damaged(5, bundle);
  damaged[0].provenance[1].actor = "someone else";
  damaged[1].provenance.erase(damaged[1].provenance.begin() + 1);
  std::swap(damaged[2].provenance[1], damaged[2].provenance[2]);
  damaged[3].provenance.erase(damaged[3].provenance.begin());
  damaged[4].provenance.pop_back();
  for (const PolicyBundle& broken : damaged) {
    CHECK_EQ(code_of(verify_bundle(broken)), std::string("integrity-failure"));
  }
}

// Control: a member scope covers a site only when the membership says so.
GPF_TEST(policy, containment_without_membership_cannot_be_established) {
  IdGenerator ids(114);
  const MemberId member = make_member(ids);
  const SiteId site = make_site(ids);
  const RuleScope by_member = RuleScope::for_members({member});
  const RuleScope by_site = RuleScope::for_sites({site});
  MembershipBinding binding;
  CHECK(!scope_contains_scope(by_member, by_site));
  CHECK(!scope_contains_scope(by_member, by_site, &binding));
  binding.entries.push_back(std::make_pair(make_member(ids), site));
  CHECK(!scope_contains_scope(by_member, by_site, &binding));
  binding.entries.front().first = member;
  CHECK(scope_contains_scope(by_member, by_site, &binding));
  CHECK(!scope_contains_scope(by_site, by_member, &binding));

  PolicyBundle bundle = small_bundle(ids);
  bundle.scope = by_member;
  bundle.rules[0].scope = by_site;
  REQUIRE(seal_bundle(bundle).ok());
  CHECK_EQ(code_of(verify_bundle(bundle)), std::string("invalid-argument"));
}
