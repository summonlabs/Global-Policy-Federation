// What the README promises about a site without contact to its federation: declared staleness, local
// decisions that keep working, and time limits that hold to the millisecond.
#include "fixtures.hpp"
#include "test_support.hpp"

#include "gpf/effective.hpp"

#include <cstdint>
#include <limits>
#include <string>

using namespace gpf;
using namespace gpf_test;

namespace {

struct Partitioned {
  SiteFixture fixture;
  Rule rule;
  EffectivePolicyInput input;

  explicit Partitioned(Millis window) {
    rule = make_rule(fixture.ids, "power", "max_kw", int_value(100), RuleClass::Mandatory);
    rule.staleness = StalenessPolicy::allow_last_known_valid(window);
    input = fixture.input();
    input.accepted_bundles.push_back(fixture.global_bundle({rule}, Generation{3}));
    input.partitioned = true;
  }

  EffectiveEntry entry() const {
    auto compiled = compile_effective_policy(input);
    return compiled.ok() ? explain_subject(*compiled, "power", "max_kw") : EffectiveEntry{};
  }
};

}  // namespace

GPF_TEST(partition, an_override_keeps_working_without_the_federation) {
  Partitioned site(kDay);
  site.input.overrides.push_back(make_override(site.fixture.ids, site.fixture.federation, site.fixture.member,
                                               site.fixture.site, site.rule, site.input.accepted_bundles[0],
                                               Generation{2}, int_value(90), "operator", "thermal envelope"));
  site.input.last_contact_at = at(site.fixture.now.ms - kHour);
  site.input.partitioned = false;
  CHECK(site.entry().state == EntryState::Overridden);
  CHECK(site.entry().value == int_value(90));

  site.input.partitioned = true;
  auto compiled = compile_effective_policy(site.input);
  REQUIRE(compiled.ok());
  const EffectiveEntry entry = explain_subject(*compiled, "power", "max_kw");
  CHECK(entry.state == EntryState::Overridden);
  CHECK(entry.value == int_value(90));
  CHECK_EQ(compiled->overrides_applied, std::size_t{1});
  CHECK_EQ(compiled->overrides_refused, std::size_t{0});
  bool says_last_known_valid = false;
  for (const std::string& line : entry.explanation) {
    says_last_known_valid = says_last_known_valid || line.find("last-known-valid") != std::string::npos;
  }
  CHECK(says_last_known_valid);

  // Outside the window there is no policy left to make an exception from.
  site.input.last_contact_at = at(site.fixture.now.ms - 2 * kDay);
  CHECK(site.entry().state == EntryState::Withheld);
}

GPF_TEST(partition, a_contact_beyond_every_window_is_not_a_recent_one) {
  Partitioned site(kDay);
  site.input.last_contact_at = Timestamp{std::numeric_limits<std::int64_t>::min()};
  CHECK(site.entry().state == EntryState::Withheld);
  CHECK_EQ(site.entry().reason_code, std::string(reasons::kPolicyWithheldStale));
  site.input.last_contact_at = Timestamp{};
  CHECK(site.entry().state == EntryState::Withheld);
}

GPF_TEST(partition, a_stale_subject_names_the_policy_that_is_withheld) {
  Partitioned site(kHour);
  site.input.last_contact_at = at(site.fixture.now.ms - kDay);
  const EffectiveEntry entry = site.entry();
  CHECK(entry.state == EntryState::Withheld);
  CHECK_EQ(entry.source_rule.to_string(), site.rule.id.to_string());
  CHECK_EQ(entry.source_generation.value, std::uint64_t{3});
  CHECK(entry.effective_class == RuleClass::Mandatory);
  CHECK(!entry.value.is_set());
}

GPF_TEST(partition, the_declared_window_holds_to_the_millisecond) {
  Partitioned site(kHour);
  site.input.last_contact_at = at(site.fixture.now.ms - kHour);
  CHECK(site.entry().state == EntryState::LastKnownValid);
  site.input.last_contact_at = at(site.fixture.now.ms - kHour - 1);
  CHECK(site.entry().state == EntryState::Withheld);
  site.input.partitioned = false;
  CHECK(site.entry().state == EntryState::Active);
}

GPF_TEST(partition, effective_and_expiry_times_hold_to_the_millisecond) {
  const auto state_with = [](std::int64_t effective_offset, std::int64_t expiry_offset) {
    SiteFixture fixture;
    Rule rule = make_rule(fixture.ids, "power", "max_kw", int_value(100), RuleClass::Mandatory);
    rule.effective_from = at(fixture.now.ms + effective_offset);
    if (expiry_offset != 0) rule.expires_at = at(fixture.now.ms + expiry_offset);
    EffectivePolicyInput input = fixture.input();
    input.accepted_bundles.push_back(fixture.global_bundle({rule}, Generation{1}));
    auto compiled = compile_effective_policy(input);
    return compiled.ok() ? explain_subject(*compiled, "power", "max_kw").state : EntryState::Absent;
  };
  CHECK(state_with(0, 1) == EntryState::Active);
  CHECK(state_with(1, 2) == EntryState::Withheld);
  CHECK(state_with(-2, -1) == EntryState::Withheld);
  SiteFixture fixture;
  Rule rule = make_rule(fixture.ids, "power", "max_kw", int_value(100), RuleClass::Mandatory);
  rule.expires_at = fixture.now;
  EffectivePolicyInput input = fixture.input();
  input.accepted_bundles.push_back(fixture.global_bundle({rule}, Generation{1}));
  auto compiled = compile_effective_policy(input);
  REQUIRE(compiled.ok());
  CHECK_EQ(explain_subject(*compiled, "power", "max_kw").reason_code, std::string(reasons::kPolicyExpired));
}
