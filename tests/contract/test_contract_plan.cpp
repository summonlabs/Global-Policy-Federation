// What plan.hpp promises about plan files and the seeded scenario.

#include "fixtures.hpp"
#include "gpf/plan.hpp"
#include "gpf/platform.hpp"
#include "test_support.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

using namespace gpf;
using namespace gpf_test;

namespace {

std::string code_of(const Status& status) { return error_code_name(status.error.code); }

FederationPlan scenario(std::uint64_t seed = 4242, std::size_t sites = 2, std::size_t bundles = 1) {
  auto plan = generate_scenario(seed, sites, bundles);
  return plan.ok() ? *plan : FederationPlan{};
}

RevocationRecord plan_revocation(IdGenerator& ids, const FederationPlan& plan, std::uint64_t sequence) {
  return make_revocation(ids, plan.federation, RevocationTarget::Rule, make_rule_id(ids).value,
                         plan.root_member, "root-operator", GrantId{}, sequence, at(kDay));
}

}  // namespace

GPF_TEST(plan, a_scenario_is_a_function_of_its_parameters) {
  const std::string first = plan_to_json(scenario()).dump(true);
  const std::int64_t started = platform::system_now_millis();
  while (platform::system_now_millis() <= started + 2) {
  }
  CHECK(plan_to_json(scenario()).dump(true) == first);
  // The same bytes on every compiler and standard library.
  CHECK_EQ(Sha256::hash(first).to_hex(), std::string("84e276f14cb5caae7cec9d883cfaf603f521dab085275bfc099a78f81a6a4322"));
  CHECK(plan_to_json(scenario(4243)).dump(true) != first);
}

GPF_TEST(plan, a_plan_that_was_saved_can_be_loaded) {
  const TempDirectory directory("plan-size");
  IdGenerator ids(285);
  FederationPlan plan = scenario();
  const MemberId publisher = plan.bundles.front().issuer_member;
  for (std::uint64_t i = 0; i < 3; ++i) {
    std::vector<Rule> rules;
    for (int n = 0; n < 800; ++n) {
      rules.push_back(make_rule(ids, "network", "path-" + std::to_string(n),
                                text_value(std::string(limits::kMaxTextLength, 'x'))));
    }
    plan.bundles.push_back(make_bundle(ids, plan.federation, publisher, Generation{i + 2}, std::move(rules),
                                       at(kDay)));
  }
  REQUIRE(validate_plan(plan).ok());
  const std::filesystem::path path = directory.child("plan.json");
  const Status saved = save_plan(plan, path);
  CHECK_EQ(code_of(saved), std::string("too-large"));
  CHECK_EQ(std::filesystem::exists(path), false);
  CHECK_EQ(saved.ok(), load_plan(path).ok());
}

GPF_TEST(plan, an_unsealed_grant_or_revocation_is_not_saved) {
  const TempDirectory directory("plan-seal");
  IdGenerator ids(286);
  FederationPlan grants = scenario();
  grants.grants.back().justification = "changed after it was sealed";
  CHECK_EQ(code_of(save_plan(grants, directory.child("grants.json"))), std::string("integrity-failure"));
  FederationPlan revocations = scenario();
  revocations.revocations.push_back(plan_revocation(ids, revocations, 1));
  revocations.revocations.back().reason = "changed after it was sealed";
  CHECK_EQ(code_of(save_plan(revocations, directory.child("revocations.json"))),
           std::string("integrity-failure"));
  CHECK(!std::filesystem::exists(directory.child("grants.json")));
  CHECK(!std::filesystem::exists(directory.child("revocations.json")));
}

GPF_TEST(plan, revocations_of_a_plan_are_validated_like_its_grants) {
  IdGenerator ids(287);
  const FederationPlan base = scenario();
  FederationPlan plan = base;
  plan.revocations = {plan_revocation(ids, plan, 1), plan_revocation(ids, plan, 5)};
  REQUIRE(validate_plan(plan).ok());
  std::swap(plan.revocations[0], plan.revocations[1]);
  CHECK_EQ(code_of(validate_plan(plan)), std::string("reordered"));
  plan.revocations = {plan_revocation(ids, plan, 1)};
  plan.revocations[0].federation = make_federation(ids);
  REQUIRE(seal_revocation(plan.revocations[0]).ok());
  CHECK_EQ(code_of(validate_plan(plan)), std::string("invalid-argument"));
  plan.revocations = {plan_revocation(ids, base, 1)};
  plan.revocations[0].reason.clear();
  REQUIRE(seal_revocation(plan.revocations[0]).ok());
  CHECK(!validate_plan(plan).ok());
}

GPF_TEST(plan, the_root_grant_of_a_plan_follows_the_rules_of_a_root) {
  FederationPlan wrong_action = scenario();
  wrong_action.grants.front().action = AuthorityAction::PublishMandatory;
  REQUIRE(seal_grant(wrong_action.grants.front()).ok());
  CHECK(!validate_plan(wrong_action).ok());
  FederationPlan wrong_issuer = scenario();
  wrong_issuer.grants.front().grantor = wrong_issuer.sites.front().member;
  REQUIRE(seal_grant(wrong_issuer.grants.front()).ok());
  CHECK(!validate_plan(wrong_issuer).ok());
}

GPF_TEST(plan, one_identity_in_a_plan_names_one_content) {
  const FederationPlan base = scenario();
  // The same entry twice is the same entry: applying it is idempotent.
  FederationPlan repeated = base;
  repeated.grants.push_back(base.grants.back());
  repeated.bundles.push_back(base.bundles.back());
  CHECK_EQ(code_of(validate_plan(repeated)), std::string("ok"));

  FederationPlan grants = base;
  grants.grants.push_back(base.grants.back());
  grants.grants.back().conflict_domains = {"power"};
  REQUIRE(seal_grant(grants.grants.back()).ok());
  CHECK_EQ(code_of(validate_plan(grants)), std::string("duplicate-identity"));

  FederationPlan bundles = base;
  bundles.bundles.push_back(base.bundles.back());
  bundles.bundles.back().rules.front().rationale = "another content";
  REQUIRE(seal_bundle(bundles.bundles.back()).ok());
  CHECK_EQ(code_of(validate_plan(bundles)), std::string("duplicate-identity"));
}

GPF_TEST(plan, a_site_of_a_plan_belongs_to_the_member_its_membership_names) {
  FederationPlan plan = scenario();
  std::swap(plan.sites[0].member, plan.sites[1].member);
  CHECK_EQ(code_of(validate_plan(plan)), std::string("conflict"));
  // Absent membership stays absent: it is reported where it is needed, not guessed here.
  plan.membership.entries.clear();
  CHECK(validate_plan(plan).ok());
}

// Control: an override is bound to policy that governs, not to policy that was revoked.
GPF_TEST(plan, control_an_override_is_bound_to_governing_policy_only) {
  IdGenerator ids(288);
  const FederationPlan plan = scenario();
  const PlanSite& site = plan.sites.front();
  AuthorityLedger ledger(plan.federation);
  ledger.set_root_member(plan.root_member);
  EffectivePolicyInput input;
  input.federation = plan.federation;
  input.member = site.member;
  input.site = site.site;
  input.now = Timestamp{platform::system_now_millis()};
  input.runtime_version = SemanticVersion{1, 0, 0};
  input.accepted_bundles = {plan.bundles.front()};
  input.capability_catalog = plan.catalog;
  input.capabilities.catalog_generation = plan.catalog.generation;
  input.capabilities.capabilities = plan.catalog.capabilities;
  input.membership = &plan.membership;
  input.authority = &ledger;
  const auto bind = [&]() {
    auto policy = compile_effective_policy(input);
    if (!policy.ok()) return Status::failure(policy.error);
    auto record = make_override_for_subject(ids, plan, site, *policy, "power", "max_kw", int_value(90), GrantId{},
                                            "site-operator", "thermal envelope", input.now, Generation{1});
    return record.ok() ? Status::success() : Status::failure(record.error);
  };
  REQUIRE(ledger.restore(plan.grants, {}, Epoch{}, input.now).ok());
  CHECK_EQ(code_of(bind()), std::string("ok"));
  const RevocationRecord revoked =
      make_revocation(ids, plan.federation, RevocationTarget::Bundle, plan.bundles.front().id.value,
                      plan.root_member, "root-operator", GrantId{}, 1, at(kDay));
  REQUIRE(ledger.restore(plan.grants, {revoked}, Epoch{}, input.now).ok());
  CHECK_EQ(code_of(bind()), std::string("invalid-state"));
}

// Control: the bounds of the scenario, and the largest one written and read.
GPF_TEST(plan, control_the_bounds_of_a_scenario) {
  const TempDirectory directory("plan-bounds");
  CHECK(!generate_scenario(1, 0, 1).ok());
  CHECK(!generate_scenario(1, 1, 0).ok());
  CHECK(!generate_scenario(1, 65, 1).ok());
  CHECK(!generate_scenario(1, 1, 17).ok());
  CHECK(!generate_scenario(1, SIZE_MAX, SIZE_MAX).ok());
  for (const std::uint64_t seed : {std::uint64_t{0}, UINT64_MAX}) {
    auto plan = generate_scenario(seed, 64, 16);
    REQUIRE(plan.ok());
    const std::filesystem::path path = directory.child("plan-" + std::to_string(seed) + ".json");
    REQUIRE(save_plan(*plan, path).ok());
    auto loaded = load_plan(path);
    REQUIRE(loaded.ok());
    CHECK(plan_to_json(*loaded).dump(true) == plan_to_json(*plan).dump(true));
  }
}
