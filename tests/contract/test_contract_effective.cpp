// What the README promises about conflict handling and effective policy, case by case, and an
// independent reading of the precedence rules that is compared with the compiler.
#include "fixtures.hpp"
#include "test_support.hpp"

#include "gpf/effective.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <map>
#include <set>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

using namespace gpf;
using namespace gpf_test;

namespace {

using Subject = std::pair<std::string, std::string>;

template <class T>
void shuffle_items(std::vector<T>& items, Rng& rng) {
  for (std::size_t i = items.size(); i > 1; --i) {
    std::swap(items[i - 1], items[static_cast<std::size_t>(rng.below(i))]);
  }
}

// ---------------------------------------------------------------------------------------
// The precedence rules, written down a second time from the README
// ---------------------------------------------------------------------------------------

struct SeenRule {
  const Rule* rule{nullptr};
  const PolicyBundle* bundle{nullptr};
  bool local{false};
  EntryState state{EntryState::Active};  // Active and LastKnownValid: usable
  NegotiationOutcome outcome{NegotiationOutcome::Satisfied};
};

struct Expected {
  EntryState state{EntryState::Absent};
  RuleClass rule_class{RuleClass::Default};
  bool has_value{false};
  SettingValue value{};
  bool disagree{false};
  std::set<RuleId> participants;
  const SeenRule* blocked_source{nullptr};
  OverrideId applied{};
};

struct World {
  EffectivePolicyInput input;
  std::map<GrantId, std::set<std::string>> rights;  // the member's own valid override rights
  std::set<RuleId> revoked_rules;
  std::set<PolicyBundleId> revoked_bundles;
};

bool in_scope(const RuleScope& scope, MemberId member, SiteId site) {
  if (scope.level == ScopeLevel::Federation) return true;
  if (scope.level == ScopeLevel::Member) {
    return std::count(scope.members.begin(), scope.members.end(), member) != 0;
  }
  return std::count(scope.sites.begin(), scope.sites.end(), site) != 0;
}

bool usable(EntryState state) {
  return state == EntryState::Active || state == EntryState::LastKnownValid;
}

int severity(EntryState state) {
  if (state == EntryState::Revoked) return 4;
  if (state == EntryState::Incompatible) return 3;
  if (state == EntryState::Indeterminate) return 2;
  return 1;
}

SeenRule look_at(const World& world, const Rule& rule, const PolicyBundle& bundle, bool local) {
  const EffectivePolicyInput& input = world.input;
  const std::int64_t now = input.now.ms;
  SeenRule seen;
  seen.rule = &rule;
  seen.bundle = &bundle;
  seen.local = local;
  if (!local && (world.revoked_rules.count(rule.id) != 0 || world.revoked_bundles.count(bundle.id) != 0)) {
    seen.state = EntryState::Revoked;
    return seen;
  }
  const bool over = (rule.expires_at.ms != 0 && now >= rule.expires_at.ms) ||
                    (bundle.expires_at.ms != 0 && now >= bundle.expires_at.ms);
  const bool early = now < rule.effective_from.ms || now < bundle.effective_from.ms;
  if (over || early) {
    seen.state = EntryState::Withheld;
    return seen;
  }
  NegotiationOutcome refusal = NegotiationOutcome::Satisfied;
  NegotiationOutcome deferral = NegotiationOutcome::Satisfied;
  NegotiationOutcome remark = NegotiationOutcome::Satisfied;
  for (const CapabilityRequirement& requirement : rule.capability_requirements) {
    const CapabilityRef* known = input.capability_catalog.find(requirement.capability);
    const CapabilityRef* declared = input.capabilities.find(requirement.capability);
    NegotiationOutcome outcome = NegotiationOutcome::Satisfied;
    if (known == nullptr) {
      outcome = NegotiationOutcome::UnknownCapability;
    } else if (declared == nullptr) {
      outcome = input.capabilities.catalog_generation < input.capability_catalog.generation
                    ? NegotiationOutcome::CatalogStale
                    : NegotiationOutcome::UnsupportedCapability;
    } else if (declared->version < requirement.min_version) {
      outcome = NegotiationOutcome::VersionMismatch;
    }
    if (outcome == NegotiationOutcome::Satisfied) continue;
    const bool refuses = outcome == NegotiationOutcome::UnsupportedCapability ||
                         outcome == NegotiationOutcome::VersionMismatch;
    NegotiationOutcome& slot = requirement.optional ? remark : (refuses ? refusal : deferral);
    if (slot == NegotiationOutcome::Satisfied) slot = outcome;
  }
  if (refusal != NegotiationOutcome::Satisfied) {
    seen.state = EntryState::Incompatible;
    seen.outcome = refusal;
    return seen;
  }
  if (deferral != NegotiationOutcome::Satisfied) {
    seen.state = EntryState::Indeterminate;
    seen.outcome = deferral;
    return seen;
  }
  seen.outcome = remark;
  if (local || !input.partitioned) return seen;
  const StalenessPolicy& declared =
      rule.staleness.mode == StalenessPolicy::Mode::AllowLastKnownValid ? rule.staleness : bundle.staleness;
  const bool inside = declared.mode == StalenessPolicy::Mode::AllowLastKnownValid &&
                      now - input.last_contact_at.ms <= declared.max_staleness_ms;
  seen.state = inside ? EntryState::LastKnownValid : EntryState::Withheld;
  return seen;
}

struct Reading {
  std::map<Subject, std::vector<SeenRule>> seen;
  std::map<Subject, Expected> entries;
  std::size_t superseded{0};
};

void decide(const World& world, const std::vector<SeenRule>& rules, Expected& out) {
  std::vector<const SeenRule*> candidates;
  RuleClass highest = RuleClass::Advisory;
  for (const SeenRule& seen : rules) {
    if (usable(seen.state)) highest = std::max(highest, seen.rule->rule_class);
  }
  for (const SeenRule& seen : rules) {
    if (usable(seen.state) && seen.rule->rule_class == highest) candidates.push_back(&seen);
  }
  if (candidates.empty()) {
    const SeenRule* worst = nullptr;
    for (const SeenRule& seen : rules) {
      if (worst == nullptr || severity(seen.state) > severity(worst->state) ||
          (seen.state == worst->state &&
           std::tie(seen.rule->id, seen.bundle->id) < std::tie(worst->rule->id, worst->bundle->id))) {
        worst = &seen;
      }
    }
    out.state = worst->state;
    out.rule_class = worst->rule->rule_class;
    out.blocked_source = worst;
    return;
  }
  std::vector<const SeenRule*> tier;
  for (const SeenRule* candidate : candidates) {
    bool outranked = false;
    for (const SeenRule* other : candidates) {
      if (highest == RuleClass::Mandatory) {
        outranked = outranked || (other->rule->scope.level == candidate->rule->scope.level &&
                                  other->rule->precedence > candidate->rule->precedence);
      } else {
        outranked = outranked || (other->local && !candidate->local);
      }
    }
    if (!outranked) tier.push_back(candidate);
  }
  out.rule_class = highest;
  for (const SeenRule* member : tier) {
    out.disagree = out.disagree || !(member->rule->value == tier.front()->rule->value);
  }
  if (out.disagree) {
    for (const SeenRule* member : tier) out.participants.insert(member->rule->id);
  } else {
    out.has_value = true;
    out.value = tier.front()->rule->value;
  }
  if (highest == RuleClass::Advisory) {
    out.state = EntryState::Advisory;
    return;
  }
  out.state = out.disagree ? EntryState::Conflicted : tier.front()->state;
  if (out.disagree || highest != RuleClass::Mandatory) return;

  OverridePermission permission = OverridePermission::Allowed;
  for (const SeenRule* member : tier) permission = std::min(permission, member->rule->override_permission);
  const LocalOverride* best = nullptr;
  for (const LocalOverride& record : world.input.overrides) {
    if (record.domain != tier.front()->rule->domain || record.subject != tier.front()->rule->subject) continue;
    bool bound = false;
    for (const SeenRule* member : tier) {
      bound = bound || (record.target_rule == member->rule->id &&
                        record.target_rule_digest == *compute_rule_digest(*member->rule) &&
                        record.target_bundle_generation == member->bundle->global_generation &&
                        record.target_bundle_digest == member->bundle->integrity_digest);
    }
    if (!bound || record.is_expired_at(world.input.now)) continue;
    if (permission == OverridePermission::Prohibited) continue;
    const auto right = world.rights.find(record.authority);
    const bool cited_right = right != world.rights.end() &&
                             (right->second.empty() || right->second.count(record.domain) != 0);
    const bool needs_right =
        permission == OverridePermission::AllowedWithAuthority || !record.authority.is_nil();
    if (needs_right && !cited_right) continue;
    if (best == nullptr || record.local_generation > best->local_generation ||
        (record.local_generation == best->local_generation && record.id < best->id)) {
      best = &record;
    }
  }
  if (best != nullptr) {
    out.state = EntryState::Overridden;
    out.value = best->value;
    out.applied = best->id;
  }
}

void read_policy(const World& world, Reading& out) {
  using Publisher = std::tuple<bool, MemberId, ScopeLevel, std::set<MemberId>, std::set<SiteId>>;
  std::map<Publisher, Generation> newest;
  const auto publisher_of = [](const PolicyBundle& bundle, bool local) {
    return Publisher{local, bundle.issuer_member, bundle.scope.level,
                     std::set<MemberId>(bundle.scope.members.begin(), bundle.scope.members.end()),
                     std::set<SiteId>(bundle.scope.sites.begin(), bundle.scope.sites.end())};
  };
  const EffectivePolicyInput& input = world.input;
  std::vector<std::pair<const PolicyBundle*, bool>> held;
  for (const PolicyBundle& bundle : input.accepted_bundles) held.emplace_back(&bundle, false);
  for (const PolicyBundle& bundle : input.local_bundles) held.emplace_back(&bundle, true);
  for (const auto& [bundle, local] : held) {
    if (!in_scope(bundle->scope, input.member, input.site)) continue;
    Generation& generation = newest[publisher_of(*bundle, local)];
    generation = std::max(generation, bundle->global_generation);
  }
  for (const auto& [bundle, local] : held) {
    if (!in_scope(bundle->scope, input.member, input.site)) continue;
    for (const Rule& rule : bundle->rules) {
      if (!in_scope(rule.scope, input.member, input.site)) continue;
      if (bundle->global_generation < newest[publisher_of(*bundle, local)]) {
        ++out.superseded;
        continue;
      }
      out.seen[Subject{rule.domain, rule.subject}].push_back(look_at(world, rule, *bundle, local));
    }
  }
  for (const auto& [subject, rules] : out.seen) decide(world, rules, out.entries[subject]);
}

// ---------------------------------------------------------------------------------------
// Small random worlds
// ---------------------------------------------------------------------------------------

struct Parts {
  AuthorityGrant root;
  std::vector<AuthorityGrant> grants;
  std::vector<RevocationRecord> revocations;
};

bool build_ledger(const SiteFixture& fixture, const Parts& parts, AuthorityLedger& ledger) {
  ledger.set_federation(fixture.federation);
  ledger.set_root_member(fixture.operator_member);
  if (!ledger.add_root_grant(parts.root, fixture.now).ok()) return false;
  for (const AuthorityGrant& grant : parts.grants) {
    if (!ledger.add_grant(grant, fixture.now, &fixture.membership).ok()) return false;
  }
  for (const RevocationRecord& record : parts.revocations) {
    if (!ledger.add_revocation(record, fixture.now, &fixture.membership).ok()) return false;
  }
  return true;
}

Parts standard_grants(SiteFixture& fixture) {
  Parts parts;
  parts.root = make_grant(fixture.ids, fixture.federation, fixture.operator_member, fixture.member, GrantId{},
                          AuthorityAction::Delegate, RuleScope::for_members({fixture.member}));
  return parts;
}

AuthorityGrant child_grant(SiteFixture& fixture, const Parts& parts, MemberId grantee, AuthorityAction action,
                           std::vector<std::string> domains) {
  return make_grant(fixture.ids, fixture.federation, fixture.member, grantee, parts.root.id, action,
                    RuleScope::for_members({fixture.member}), std::move(domains));
}

std::vector<Rule> random_rules(SiteFixture& fixture, Rng& rng, const RuleScope& bundle_scope, SiteId other_site,
                               bool local, const std::vector<Rule>& earlier) {
  static const std::vector<Subject> kSubjects = {
      {"power", "max_kw"}, {"power-aux", "max_kw"}, {"a/b", "c"}, {"a", "b/c"}};
  static const std::vector<std::string> kCapabilities = {"cap.a", "cap.b", "cap.c", "cap.d"};
  const std::int64_t now = fixture.now.ms;
  std::vector<Rule> rules;
  std::set<std::tuple<std::string, RuleClass, std::uint32_t>> taken;
  const std::size_t count = 1 + static_cast<std::size_t>(rng.below(4));
  for (std::size_t i = 0; i < count; ++i) {
    const Subject& subject = kSubjects[static_cast<std::size_t>(rng.below(kSubjects.size()))];
    const std::uint64_t pick = rng.below(10);
    const RuleClass rule_class = pick < 5 && !local ? RuleClass::Mandatory
                                                    : (pick < 8 ? RuleClass::Default : RuleClass::Advisory);
    const std::uint32_t precedence =
        rule_class == RuleClass::Mandatory ? static_cast<std::uint32_t>(rng.below(3)) : 0u;
    if (!taken.insert({subject.first + "/" + subject.second, rule_class, precedence}).second) continue;
    RuleScope scope = bundle_scope;
    if (bundle_scope.level == ScopeLevel::Federation) {
      const std::uint64_t level = rng.below(4);
      if (level == 1) scope = RuleScope::for_members({fixture.member});
      if (level == 2) scope = RuleScope::for_sites({fixture.site});
      if (level == 3 && rng.chance(1, 3)) scope = RuleScope::for_sites({other_site});
    }
    Rule rule = make_rule(fixture.ids, subject.first, subject.second,
                          int_value(static_cast<std::int64_t>(1 + rng.below(2))), rule_class, scope, precedence,
                          SemanticVersion{static_cast<std::uint32_t>(1 + rng.below(2)), 0, 0});
    if (rule_class == RuleClass::Mandatory) {
      rule.override_permission = static_cast<OverridePermission>(rng.below(3));
      if (rng.chance(1, 2)) rule.staleness = StalenessPolicy::allow_last_known_valid(1000);
    }
    if (rng.chance(1, 8)) rule.expires_at = at(now - 1 + static_cast<std::int64_t>(rng.below(3)));
    if (rng.chance(1, 8)) {
      rule.effective_from = at(now - 1 + static_cast<std::int64_t>(rng.below(3)));
      rule.expires_at = Timestamp{};
    }
    for (const std::string& capability : kCapabilities) {
      if (!rng.chance(1, 8)) continue;
      rule.capability_requirements.push_back(CapabilityRequirement{
          capability, SemanticVersion{static_cast<std::uint32_t>(1 + rng.below(2)), 0, 0}, rng.chance(1, 3)});
    }
    // Now and then a rule identity that another bundle states as well, with its own content.
    if (!local && !earlier.empty() && rng.chance(1, 8)) {
      const RuleId shared = earlier[static_cast<std::size_t>(rng.below(earlier.size()))].id;
      const bool used = std::any_of(rules.begin(), rules.end(), [&](const Rule& r) { return r.id == shared; });
      if (!used) rule.id = shared;
    }
    rules.push_back(std::move(rule));
  }
  return rules;
}

std::string describe(const Subject& subject) { return subject.first + " | " + subject.second; }

const ConflictRecord* find_conflict(const EffectivePolicy& policy, ConflictId id) {
  for (const ConflictRecord& record : policy.conflicts) {
    if (record.id == id) return &record;
  }
  return nullptr;
}

bool reason_fits(const EffectiveEntry& entry) {
  const std::string& code = entry.reason_code;
  const auto one_of = [&](std::initializer_list<const char*> codes) {
    return std::any_of(codes.begin(), codes.end(), [&](const char* each) { return code == each; });
  };
  switch (entry.state) {
    case EntryState::Active: return one_of({"mandatory-policy-applied", "default-policy-applied"});
    case EntryState::LastKnownValid: return one_of({reasons::kPolicyLastKnownValid});
    case EntryState::Overridden: return one_of({"local-override-applied"});
    case EntryState::Advisory: return one_of({reasons::kAdvisoryOnly, reasons::kContradictoryAdvisory});
    case EntryState::Conflicted:
      return one_of({reasons::kContradictoryMandatory, reasons::kContradictoryDefault});
    case EntryState::Withheld:
      return one_of({reasons::kPolicyExpired, reasons::kPolicyNotYetEffective, reasons::kPolicyWithheldStale});
    case EntryState::Revoked: return one_of({reasons::kPolicyRevoked, reasons::kRuleRevoked});
    case EntryState::Incompatible:
      return one_of({reasons::kCapabilityUnsatisfied, reasons::kRuntimeIncompatible});
    case EntryState::Indeterminate:
      return one_of({reasons::kCatalogStale}) ? entry.capability_outcome == NegotiationOutcome::CatalogStale
                                              : one_of({reasons::kCapabilityUnknown});
    case EntryState::Absent: return false;
  }
  return false;
}

// Two publishers state one subject each way; the ids decide nothing.
PolicyBundle bundle_from(SiteFixture& fixture, MemberId issuer, std::vector<Rule> rules,
                         Generation generation = Generation{1}) {
  return fixture.global_bundle(std::move(rules), generation, StalenessPolicy::require_fresh(), Timestamp{0},
                               SemanticVersion{1, 0, 0}, Generation{1}, RuleScope::federation(), issuer);
}

std::size_t receipts_with(const EffectivePolicy& policy, ReceiptKind kind, const std::string& reason) {
  std::size_t total = 0;
  for (const Receipt& receipt : policy.receipts) {
    if (receipt.kind == kind && receipt.reason_code == reason) ++total;
  }
  return total;
}

bool reads_back(const EffectivePolicy& policy, std::string& why) {
  auto parsed = JsonValue::parse(effective_policy_to_json(policy).dump());
  if (!parsed.ok()) {
    why = parsed.error.to_string();
    return false;
  }
  auto restored = effective_policy_from_json(*parsed);
  if (!restored.ok()) {
    why = restored.error.to_string();
    return false;
  }
  return restored->digest == policy.digest;
}

}  // namespace

GPF_TEST(effective, random_policies_follow_the_written_precedence_in_any_order) {
  constexpr int kWorlds = 4000;
  std::map<EntryState, std::size_t> states;
  std::size_t conflicts = 0;
  int reported = 0;
  for (int number = 0; number < kWorlds && reported < 5; ++number) {
    const std::uint64_t seed = 977ull * static_cast<std::uint64_t>(number) + 31ull;
    Rng rng(seed);
    SiteFixture fixture(seed + 1);
    const SiteId other_site = make_site(fixture.ids);
    const MemberId other_member = make_member(fixture.ids);
    World world;
    world.input = fixture.input();
    world.input.capability_catalog = fixture.catalog(
        Generation{2},
        {{"cap.a", SemanticVersion{2, 0, 0}}, {"cap.b", SemanticVersion{2, 0, 0}}, {"cap.c", SemanticVersion{2, 0, 0}}});
    world.input.capabilities = fixture.snapshot(
        Generation{rng.chance(1, 2) ? 2u : 1u},
        {{"cap.a", SemanticVersion{1, 5, 0}}, {"cap.b", SemanticVersion{2, 0, 0}}});
    world.input.partitioned = rng.chance(1, 3);
    world.input.last_contact_at = at(fixture.now.ms - 999 - static_cast<std::int64_t>(rng.below(3)));

    const std::vector<MemberId> issuers = {fixture.operator_member, fixture.second_operator_member, other_member};
    std::vector<Rule> earlier;
    const std::size_t bundle_count = 1 + static_cast<std::size_t>(rng.below(5));
    for (std::size_t b = 0; b < bundle_count; ++b) {
      RuleScope scope = RuleScope::federation();
      const std::uint64_t pick = rng.below(9);
      if (pick == 5) scope = RuleScope::for_members({fixture.member});
      if (pick == 6) scope = RuleScope::for_sites({fixture.site, other_site});
      if (pick == 7) scope = RuleScope::for_sites({other_site});
      if (pick == 8) scope = RuleScope::for_members({other_member});
      std::vector<Rule> rules = random_rules(fixture, rng, scope, other_site, false, earlier);
      earlier.insert(earlier.end(), rules.begin(), rules.end());
      PolicyBundle bundle = make_bundle(
          fixture.ids, fixture.federation, issuers[static_cast<std::size_t>(rng.below(3))],
          Generation{1 + rng.below(3)}, std::move(rules), at(fixture.now.ms - kDay), scope,
          rng.chance(1, 4) ? StalenessPolicy::allow_last_known_valid(1000) : StalenessPolicy::require_fresh());
      if (rng.chance(1, 10)) bundle.expires_at = at(fixture.now.ms - 1 + static_cast<std::int64_t>(rng.below(3)));
      if (rng.chance(1, 10)) bundle.effective_from = at(fixture.now.ms - 1 + static_cast<std::int64_t>(rng.below(3)));
      if (bundle.expires_at.ms != 0 && bundle.expires_at.ms <= bundle.effective_from.ms) bundle.expires_at = at(0);
      REQUIRE(seal_bundle(bundle).ok());
      world.input.accepted_bundles.push_back(std::move(bundle));
    }
    const std::size_t local_count = static_cast<std::size_t>(rng.below(3));
    for (std::size_t b = 0; b < local_count; ++b) {
      world.input.local_bundles.push_back(
          fixture.local_bundle(random_rules(fixture, rng, RuleScope::for_sites({fixture.site}), other_site, true, {}),
                               Generation{1 + rng.below(2)}));
    }

    Parts parts = standard_grants(fixture);
    const AuthorityGrant power = child_grant(fixture, parts, fixture.member, AuthorityAction::OverridePolicy, {"power"});
    const AuthorityGrant rest =
        child_grant(fixture, parts, fixture.member, AuthorityAction::OverridePolicy, {"a", "a/b", "power"});
    const AuthorityGrant withdrawn =
        child_grant(fixture, parts, fixture.member, AuthorityAction::OverridePolicy, {});
    const AuthorityGrant foreign = child_grant(fixture, parts, other_member, AuthorityAction::OverridePolicy, {});
    const AuthorityGrant publish = child_grant(fixture, parts, fixture.member, AuthorityAction::PublishPolicy, {});
    parts.grants = {power, rest, withdrawn, foreign, publish};
    world.rights[power.id] = {"power"};
    world.rights[rest.id] = {"a", "a/b", "power"};
    std::uint64_t sequence = 0;
    const auto revoke = [&](RevocationTarget target, Id128 id) {
      parts.revocations.push_back(make_revocation(fixture.ids, fixture.federation, target, id, fixture.operator_member,
                                                  "federation-operator", GrantId{}, ++sequence, fixture.now));
    };
    revoke(RevocationTarget::Grant, withdrawn.id.value);
    const auto maybe_revoke = [&](const std::vector<PolicyBundle>& bundles) {
      if (bundles.empty() || !rng.chance(1, 5)) return;
      const PolicyBundle& bundle = bundles[static_cast<std::size_t>(rng.below(bundles.size()))];
      if (rng.chance(1, 2)) {
        revoke(RevocationTarget::Bundle, bundle.id.value);
        world.revoked_bundles.insert(bundle.id);
      } else {
        const RuleId id = bundle.rules[static_cast<std::size_t>(rng.below(bundle.rules.size()))].id;
        revoke(RevocationTarget::Rule, id.value);
        world.revoked_rules.insert(id);
      }
    };
    maybe_revoke(world.input.accepted_bundles);
    maybe_revoke(world.input.local_bundles);

    const std::vector<GrantId> cited = {GrantId{}, power.id, rest.id, withdrawn.id, foreign.id, publish.id};
    const std::size_t override_count = static_cast<std::size_t>(rng.below(5));
    for (std::size_t i = 0; i < override_count; ++i) {
      const auto& bundles = world.input.accepted_bundles;
      const PolicyBundle& bundle = bundles[static_cast<std::size_t>(rng.below(bundles.size()))];
      const Rule& rule = bundle.rules[static_cast<std::size_t>(rng.below(bundle.rules.size()))];
      LocalOverride record = make_override(
          fixture.ids, fixture.federation, fixture.member, fixture.site, rule, bundle, Generation{1 + rng.below(3)},
          int_value(static_cast<std::int64_t>(7 + rng.below(3))), "operator", "random world",
          cited[static_cast<std::size_t>(rng.below(cited.size()))], fixture.now,
          rng.chance(1, 8) ? at(fixture.now.ms + static_cast<std::int64_t>(rng.below(2))) : at(0));
      if (rng.chance(1, 10)) record.target_bundle_generation = Generation{bundle.global_generation.value + 1};
      REQUIRE(seal_override(record).ok());
      world.input.overrides.push_back(std::move(record));
    }

    AuthorityLedger ledger;
    REQUIRE(build_ledger(fixture, parts, ledger));
    world.input.authority = &ledger;
    world.input.membership = &fixture.membership;

    auto compiled = compile_effective_policy(world.input);
    if (!compiled.ok()) NOTE("world " + std::to_string(number) + ": " + compiled.error.to_string());
    REQUIRE(compiled.ok());
    Reading expected;
    read_policy(world, expected);

    bool same = compiled->entries.size() == expected.entries.size() &&
                compiled->rules_superseded == expected.superseded &&
                receipts_with(*compiled, ReceiptKind::Superseded, reasons::kGenerationSuperseded) == expected.superseded;
    std::string why = same ? "" : "number of entries or superseded rules";
    std::size_t disagreements = 0;
    for (const auto& [subject, want] : expected.entries) {
      const EffectiveEntry* entry = compiled->find(subject.first, subject.second);
      if (want.disagree) ++disagreements;
      bool fits = entry != nullptr && entry->state == want.state && entry->effective_class == want.rule_class &&
                  entry->applied_override == want.applied && reason_fits(*entry) && !entry->explanation.empty();
      if (fits && want.has_value) fits = entry->value == want.value;
      if (fits && want.blocked_source != nullptr) {
        fits = entry->source_rule == want.blocked_source->rule->id &&
               entry->source_bundle == want.blocked_source->bundle->id && !entry->value.is_set() &&
               entry->capability_outcome == want.blocked_source->outcome;
      }
      if (fits && want.disagree) {
        const ConflictRecord* record = find_conflict(*compiled, entry->conflict);
        fits = record != nullptr && record->domain == subject.first && record->subject == subject.second &&
               std::vector<RuleId>(want.participants.begin(), want.participants.end()) == record->participants;
      } else if (fits) {
        fits = entry->conflict.is_nil();
      }
      if (!fits) {
        same = false;
        why = describe(subject) + ": expected " + entry_state_name(want.state) + ", compiled " +
              (entry == nullptr ? "nothing" : entry_state_name(entry->state)) +
              (entry == nullptr ? "" : " (" + entry->reason_code + ")");
      }
      if (entry != nullptr) ++states[entry->state];
    }
    conflicts += disagreements;
    if (same && compiled->conflicts.size() != disagreements) {
      same = false;
      why = "number of conflicts";
    }
    std::set<ReceiptId> identities;
    for (const Receipt& receipt : compiled->receipts) identities.insert(receipt.id);
    if (same && identities.size() != compiled->receipts.size()) {
      same = false;
      why = "two receipts share one identity";
    }
    if (same && !reads_back(*compiled, why)) same = false;

    // The same world, every list in another order.
    AuthorityLedger other_ledger;
    Parts other_parts = parts;
    shuffle_items(other_parts.grants, rng);
    REQUIRE(build_ledger(fixture, other_parts, other_ledger));
    EffectivePolicyInput shuffled = world.input;
    shuffled.authority = &other_ledger;
    shuffle_items(shuffled.accepted_bundles, rng);
    shuffle_items(shuffled.local_bundles, rng);
    shuffle_items(shuffled.overrides, rng);
    shuffle_items(shuffled.capabilities.capabilities, rng);
    shuffle_items(shuffled.capability_catalog.capabilities, rng);
    for (PolicyBundle& bundle : shuffled.accepted_bundles) shuffle_items(bundle.rules, rng);
    // The way a runtime compiles: the bundles were verified when they were accepted.
    shuffled.verify_bundle_integrity = false;
    auto again = compile_effective_policy(shuffled);
    if (!again.ok()) NOTE("world " + std::to_string(number) + " shuffled: " + again.error.to_string());
    REQUIRE(again.ok());
    if (same && again->digest != compiled->digest) {
      same = false;
      why = "another digest for the same input in another order";
    }
    if (!same) {
      ++reported;
      NOTE("world " + std::to_string(number) + " seed " + std::to_string(seed) + ": " + why);
    }
    CHECK(same);
  }
  // The worlds reach every state, or the comparison would be about nothing.
  for (const EntryState state :
       {EntryState::Active, EntryState::Overridden, EntryState::LastKnownValid, EntryState::Advisory,
        EntryState::Conflicted, EntryState::Withheld, EntryState::Revoked, EntryState::Incompatible,
        EntryState::Indeterminate}) {
    if (reported == 0) CHECK(states[state] > 50);
  }
  if (reported == 0) CHECK(conflicts > 100);
}

GPF_TEST(effective, subjects_whose_names_join_to_one_text_stay_two_subjects) {
  SiteFixture fixture;
  EffectivePolicyInput input = fixture.input();
  Rule left = make_rule(fixture.ids, "a/b", "c", int_value(1), RuleClass::Mandatory);
  Rule right = make_rule(fixture.ids, "a", "b/c", int_value(2), RuleClass::Mandatory);
  input.accepted_bundles.push_back(bundle_from(fixture, fixture.operator_member, {left}));
  input.accepted_bundles.push_back(bundle_from(fixture, fixture.second_operator_member, {right}));
  const LocalOverride record =
      make_override(fixture.ids, fixture.federation, fixture.member, fixture.site, right, input.accepted_bundles[1],
                    Generation{1}, int_value(9), "operator", "one of the two");
  input.overrides.push_back(record);
  auto compiled = compile_effective_policy(input);
  REQUIRE(compiled.ok());
  CHECK_EQ(compiled->conflicts.size(), std::size_t{0});
  CHECK_EQ(compiled->entries.size(), std::size_t{2});
  const EffectiveEntry first = explain_subject(*compiled, "a/b", "c");
  const EffectiveEntry second = explain_subject(*compiled, "a", "b/c");
  CHECK(first.state == EntryState::Active);
  CHECK(first.value == int_value(1));
  CHECK(second.state == EntryState::Overridden);
  CHECK(second.value == int_value(9));
}

GPF_TEST(effective, neighbouring_domain_names_are_read_back) {
  // '-' and '.' sort before the slash that joins domain and subject.
  SiteFixture fixture;
  EffectivePolicyInput input = fixture.input();
  input.accepted_bundles.push_back(fixture.global_bundle(
      {make_rule(fixture.ids, "power", "max_kw", int_value(1)), make_rule(fixture.ids, "power-aux", "max_kw", int_value(2)),
       make_rule(fixture.ids, "power.rack", "max_kw", int_value(3))},
      Generation{1}));
  auto compiled = compile_effective_policy(input);
  REQUIRE(compiled.ok());
  CHECK(validate_effective_policy(*compiled).ok());
  std::string why;
  const bool read = reads_back(*compiled, why);
  if (!read) NOTE(why);
  CHECK(read);
}

GPF_TEST(effective, precedence_orders_only_rules_of_one_scope_level) {
  SiteFixture fixture;
  Rule wide = make_rule(fixture.ids, "power", "max_kw", int_value(110), RuleClass::Mandatory, RuleScope::federation(), 5);
  Rule narrow = make_rule(fixture.ids, "power", "max_kw", int_value(100), RuleClass::Mandatory,
                          RuleScope::for_sites({fixture.site}), 1);
  Rule outranked = make_rule(fixture.ids, "power", "max_kw", int_value(90), RuleClass::Mandatory,
                             RuleScope::federation(), 4);
  EffectivePolicyInput input = fixture.input();
  input.accepted_bundles.push_back(bundle_from(fixture, fixture.operator_member, {wide, outranked}));
  input.accepted_bundles.push_back(bundle_from(fixture, fixture.second_operator_member, {narrow}));
  auto compiled = compile_effective_policy(input);
  REQUIRE(compiled.ok());
  const EffectiveEntry entry = explain_subject(*compiled, "power", "max_kw");
  CHECK(entry.state == EntryState::Conflicted);
  REQUIRE(compiled->conflicts.size() == 1);
  std::vector<RuleId> both = {wide.id, narrow.id};
  std::sort(both.begin(), both.end());
  CHECK(compiled->conflicts[0].participants == both);

  // The same value is an agreement, and the prohibition of the other level governs it.
  narrow.value = int_value(110);
  narrow.override_permission = OverridePermission::Prohibited;
  EffectivePolicyInput agreeing = fixture.input();
  agreeing.accepted_bundles.push_back(bundle_from(fixture, fixture.operator_member, {wide, outranked}));
  agreeing.accepted_bundles.push_back(bundle_from(fixture, fixture.second_operator_member, {narrow}));
  agreeing.overrides.push_back(make_override(fixture.ids, fixture.federation, fixture.member, fixture.site, wide,
                                             agreeing.accepted_bundles[0], Generation{1}, int_value(95), "operator",
                                             "tighter envelope"));
  auto agreed = compile_effective_policy(agreeing);
  REQUIRE(agreed.ok());
  CHECK(explain_subject(*agreed, "power", "max_kw").state == EntryState::Active);
  CHECK(explain_subject(*agreed, "power", "max_kw").value == int_value(110));
  CHECK_EQ(receipts_with(*agreed, ReceiptKind::Rejected, reasons::kOverrideProhibited), std::size_t{1});
}

GPF_TEST(effective, a_local_advisory_stands_before_federated_ones) {
  SiteFixture fixture;
  Rule federated = make_rule(fixture.ids, "cooling", "mode", text_value("air"), RuleClass::Advisory,
                             RuleScope::federation(), 0, SemanticVersion{2, 0, 0});
  Rule local = make_rule(fixture.ids, "cooling", "mode", text_value("liquid"), RuleClass::Advisory,
                         RuleScope::for_sites({fixture.site}));
  EffectivePolicyInput input = fixture.input();
  input.accepted_bundles.push_back(fixture.global_bundle({federated}, Generation{1}));
  input.local_bundles.push_back(fixture.local_bundle({local}, Generation{1}));
  auto compiled = compile_effective_policy(input);
  REQUIRE(compiled.ok());
  const EffectiveEntry entry = explain_subject(*compiled, "cooling", "mode");
  CHECK(entry.state == EntryState::Advisory);
  CHECK(entry.value == text_value("liquid"));
  CHECK_EQ(compiled->conflicts.size(), std::size_t{0});
}

GPF_TEST(effective, local_policy_is_not_subject_to_global_revocation) {
  SiteFixture fixture;
  Rule by_rule = make_rule(fixture.ids, "power", "max_kw", int_value(90), RuleClass::Default,
                           RuleScope::for_sites({fixture.site}));
  Rule by_bundle = make_rule(fixture.ids, "power", "min_kw", int_value(10), RuleClass::Default,
                             RuleScope::for_sites({fixture.site}));
  EffectivePolicyInput input = fixture.input();
  input.local_bundles.push_back(fixture.local_bundle({by_rule}, Generation{1}));
  input.local_bundles.push_back(fixture.local_bundle({by_bundle}, Generation{1}));
  // The federation publishes the same rule and then withdraws it: the site's own copy stays.
  Rule published = by_rule;
  published.scope = RuleScope::federation();
  input.accepted_bundles.push_back(fixture.global_bundle({published}, Generation{1}));
  Parts parts = standard_grants(fixture);
  parts.revocations.push_back(make_revocation(fixture.ids, fixture.federation, RevocationTarget::Rule, by_rule.id.value,
                                              fixture.operator_member, "federation-operator", GrantId{}, 1, fixture.now));
  parts.revocations.push_back(make_revocation(fixture.ids, fixture.federation, RevocationTarget::Bundle,
                                              input.local_bundles[1].id.value, fixture.operator_member,
                                              "federation-operator", GrantId{}, 2, fixture.now));
  AuthorityLedger ledger;
  REQUIRE(build_ledger(fixture, parts, ledger));
  input.authority = &ledger;
  auto compiled = compile_effective_policy(input);
  REQUIRE(compiled.ok());
  CHECK(explain_subject(*compiled, "power", "max_kw").state == EntryState::Active);
  CHECK(explain_subject(*compiled, "power", "max_kw").value == int_value(90));
  CHECK(explain_subject(*compiled, "power", "min_kw").state == EntryState::Active);
  CHECK_EQ(compiled->rules_revoked, std::size_t{1});
}

GPF_TEST(effective, the_capability_outcome_is_the_one_that_decided) {
  const SemanticVersion one{1, 0, 0};
  const auto compile_with = [&](std::vector<CapabilityRequirement> requirements, Generation declared_against) {
    SiteFixture fixture;
    Rule rule = make_rule(fixture.ids, "cooling", "mode", text_value("liquid"), RuleClass::Mandatory);
    rule.capability_requirements = std::move(requirements);
    EffectivePolicyInput input = fixture.input();
    input.capability_catalog =
        fixture.catalog(Generation{2}, {{"a.missing", one}, {"m.old", SemanticVersion{3, 0, 0}}, {"z.present", one}});
    input.capabilities = fixture.snapshot(declared_against, {{"m.old", one}, {"z.present", one}});
    input.accepted_bundles.push_back(fixture.global_bundle({rule}, Generation{1}));
    auto compiled = compile_effective_policy(input);
    return compiled.ok() ? explain_subject(*compiled, "cooling", "mode") : EffectiveEntry{};
  };
  // A satisfied prerequisite that is listed later does not hide the one that is not.
  const EffectiveEntry unsupported =
      compile_with({{"a.missing", one, false}, {"z.present", one, false}}, Generation{2});
  CHECK(unsupported.state == EntryState::Incompatible);
  CHECK(unsupported.capability_outcome == NegotiationOutcome::UnsupportedCapability);

  const EffectiveEntry stale = compile_with({{"a.missing", one, false}, {"z.present", one, false}}, Generation{1});
  CHECK(stale.state == EntryState::Indeterminate);
  CHECK(stale.capability_outcome == NegotiationOutcome::CatalogStale);
  CHECK_EQ(stale.reason_code, std::string(reasons::kCatalogStale));

  // An optional prerequisite does not lend its answer to the one that blocks.
  const EffectiveEntry unknown = compile_with({{"a.missing", one, true}, {"b.unheard", one, false}}, Generation{1});
  CHECK(unknown.state == EntryState::Indeterminate);
  CHECK(unknown.capability_outcome == NegotiationOutcome::UnknownCapability);
  CHECK_EQ(unknown.reason_code, std::string(reasons::kCapabilityUnknown));

  const EffectiveEntry mismatch =
      compile_with({{"b.unheard", one, false}, {"m.old", SemanticVersion{2, 0, 0}, false}}, Generation{2});
  CHECK(mismatch.state == EntryState::Incompatible);
  CHECK(mismatch.capability_outcome == NegotiationOutcome::VersionMismatch);

  const EffectiveEntry optional = compile_with({{"a.missing", one, true}, {"z.present", one, false}}, Generation{2});
  CHECK(optional.state == EntryState::Active);
  CHECK(optional.capability_outcome == NegotiationOutcome::UnsupportedCapability);
}

GPF_TEST(effective, a_subject_that_may_not_be_used_names_its_source) {
  SiteFixture fixture;
  Rule expired = make_rule(fixture.ids, "power", "max_kw", int_value(100), RuleClass::Mandatory);
  expired.expires_at = fixture.now;
  Rule refused = make_rule(fixture.ids, "cooling", "mode", text_value("liquid"), RuleClass::Mandatory);
  refused.capability_requirements.push_back(CapabilityRequirement{"cooling.liquid", SemanticVersion{7, 0, 0}, false});
  EffectivePolicyInput input = fixture.input();
  input.accepted_bundles.push_back(fixture.global_bundle({expired, refused}, Generation{6}));
  auto compiled = compile_effective_policy(input);
  REQUIRE(compiled.ok());
  const PolicyBundle& bundle = input.accepted_bundles[0];
  for (const Rule& rule : {expired, refused}) {
    const EffectiveEntry entry = explain_subject(*compiled, rule.domain, rule.subject);
    CHECK(!entry_state_is_binding(entry.state));
    CHECK_EQ(entry.source_rule.to_string(), rule.id.to_string());
    CHECK_EQ(entry.source_bundle.to_string(), bundle.id.to_string());
    CHECK_EQ(entry.source_generation.value, std::uint64_t{6});
    CHECK(entry.source_rule_digest == *compute_rule_digest(rule));
    CHECK(entry.source_bundle_digest == bundle.integrity_digest);
    CHECK(entry.effective_class == RuleClass::Mandatory);
    CHECK(!entry.value.is_set());
  }
}

GPF_TEST(effective, every_conflict_has_a_receipt_of_its_own) {
  SiteFixture fixture;
  std::vector<Rule> left;
  std::vector<Rule> right;
  for (const char* subject : {"max_kw", "min_kw", "target_kw"}) {
    left.push_back(make_rule(fixture.ids, "power", subject, int_value(1), RuleClass::Mandatory));
    right.push_back(make_rule(fixture.ids, "power", subject, int_value(2), RuleClass::Mandatory));
  }
  EffectivePolicyInput input = fixture.input();
  input.accepted_bundles.push_back(bundle_from(fixture, fixture.operator_member, left));
  input.accepted_bundles.push_back(bundle_from(fixture, fixture.second_operator_member, right));
  auto compiled = compile_effective_policy(input);
  REQUIRE(compiled.ok());
  CHECK_EQ(compiled->conflicts.size(), std::size_t{3});
  CHECK_EQ(receipts_with(*compiled, ReceiptKind::ConflictRecorded, reasons::kContradictoryMandatory), std::size_t{3});
  std::set<ReceiptId> identities;
  for (const Receipt& receipt : compiled->receipts) identities.insert(receipt.id);
  CHECK_EQ(identities.size(), compiled->receipts.size());
}

GPF_TEST(effective, one_rule_identity_stated_twice_is_a_readable_conflict) {
  // A publisher revises a rule in a bundle of another scope: same identity, another value.
  SiteFixture fixture;
  Rule rule = make_rule(fixture.ids, "power", "max_kw", int_value(100), RuleClass::Default,
                        RuleScope::for_sites({fixture.site}));
  Rule revised = rule;
  revised.version = SemanticVersion{2, 0, 0};
  revised.value = int_value(120);
  EffectivePolicyInput input = fixture.input();
  input.accepted_bundles.push_back(fixture.global_bundle({rule}, Generation{1}));
  input.accepted_bundles.push_back(fixture.global_bundle({revised}, Generation{1}, StalenessPolicy::require_fresh(),
                                                         Timestamp{0}, SemanticVersion{1, 0, 0}, Generation{1},
                                                         RuleScope::for_sites({fixture.site})));
  auto compiled = compile_effective_policy(input);
  REQUIRE(compiled.ok());
  CHECK(explain_subject(*compiled, "power", "max_kw").state == EntryState::Conflicted);
  REQUIRE(compiled->conflicts.size() == 1);
  CHECK_EQ(compiled->conflicts[0].bundles.size(), std::size_t{2});
  CHECK(conflict_from_json(conflict_to_json(compiled->conflicts[0])).ok());
  std::string why;
  const bool read = reads_back(*compiled, why);
  if (!read) NOTE(why);
  CHECK(read);

  ConflictRecord alone = compiled->conflicts[0];
  alone.bundles.pop_back();
  REQUIRE(seal_conflict(alone).ok());
  CHECK(!validate_conflict(alone).ok());
}

GPF_TEST(effective, a_long_list_of_prerequisites_leaves_a_readable_receipt) {
  SiteFixture fixture;
  Rule rule = make_rule(fixture.ids, "cooling", "mode", text_value("liquid"), RuleClass::Mandatory);
  for (std::size_t i = 0; i < limits::kMaxCapabilityRequirementsPerRule; ++i) {
    const std::string digits = std::to_string(10 + i);
    rule.capability_requirements.push_back(CapabilityRequirement{
        digits + std::string(limits::kMaxIdentifierLength - digits.size(), 'x'), SemanticVersion{123456789, 123456789, 123456789}, false});
  }
  EffectivePolicyInput input = fixture.input();
  input.accepted_bundles.push_back(fixture.global_bundle({rule}, Generation{1}));
  auto compiled = compile_effective_policy(input);
  REQUIRE(compiled.ok());
  REQUIRE(!compiled->receipts.empty());
  for (const Receipt& receipt : compiled->receipts) {
    CHECK(validate_receipt(receipt).ok());
    CHECK(receipt_from_json(receipt_to_json(receipt)).ok());
  }
  // The entry still names every prerequisite.
  const EffectiveEntry entry = explain_subject(*compiled, "cooling", "mode");
  CHECK(entry.detail.size() > limits::kMaxTextLength);
  std::string why;
  CHECK(reads_back(*compiled, why));
}

GPF_TEST(effective, the_conflict_budget_counts_advisory_conflicts) {
  SiteFixture fixture;
  std::vector<Rule> left;
  std::vector<Rule> right;
  for (const char* subject : {"one", "two", "three"}) {
    left.push_back(make_rule(fixture.ids, "cooling", subject, int_value(1), RuleClass::Advisory));
    right.push_back(make_rule(fixture.ids, "cooling", subject, int_value(2), RuleClass::Advisory));
  }
  EffectivePolicyInput input = fixture.input();
  input.accepted_bundles.push_back(bundle_from(fixture, fixture.operator_member, left));
  input.accepted_bundles.push_back(bundle_from(fixture, fixture.second_operator_member, right));
  input.max_conflicts = 2;
  auto refused = compile_effective_policy(input);
  CHECK(!refused.ok());
  CHECK_EQ(error_code_name(refused.error.code), std::string("too-large"));
  input.max_conflicts = 3;
  CHECK(compile_effective_policy(input).ok());
}

GPF_TEST(effective, receipts_of_equal_standing_are_ordered_by_identity) {
  // Hundreds of overrides refused for three reasons: the order of equal receipts, and with it the
  // digest, may not depend on the sort routine of the platform that compiles.
  SiteFixture fixture;
  const Rule mandatory = make_rule(fixture.ids, "power", "max_kw", int_value(1), RuleClass::Mandatory);
  const Rule standard = make_rule(fixture.ids, "power", "min_kw", int_value(1));
  const Rule absent = make_rule(fixture.ids, "power", "unused_kw", int_value(1), RuleClass::Mandatory);
  EffectivePolicyInput input = fixture.input();
  input.accepted_bundles.push_back(fixture.global_bundle({mandatory, standard}, Generation{1}));
  Rng rng(285);
  for (int i = 0; i < 600; ++i) {
    const std::uint64_t pick = rng.below(3);
    const Rule& target = pick == 0 ? mandatory : (pick == 1 ? standard : absent);
    input.overrides.push_back(make_override(fixture.ids, fixture.federation, fixture.member, fixture.site, target,
                                            input.accepted_bundles[0], Generation{1}, int_value(2), "operator",
                                            "refused", GrantId{}, at(0), at(fixture.now.ms - 1)));
  }
  auto compiled = compile_effective_policy(input);
  REQUIRE(compiled.ok());
  std::map<std::string, std::vector<OverrideId>> order;
  for (const Receipt& receipt : compiled->receipts) {
    if (!receipt.override_id.is_nil()) order[receipt.reason_code].push_back(receipt.override_id);
  }
  CHECK_EQ(order.size(), std::size_t{3});
  for (const auto& [reason, identities] : order) {
    CHECK(identities.size() > 100);
    const bool sorted = std::is_sorted(identities.begin(), identities.end());
    if (!sorted) NOTE("receipts of '" + reason + "' are not in order");
    CHECK(sorted);
  }
}

GPF_TEST(effective, the_grant_an_override_cites_is_the_one_that_is_judged) {
  SiteFixture fixture;
  Rule rule = make_rule(fixture.ids, "power", "max_kw", int_value(100), RuleClass::Mandatory);
  rule.override_permission = OverridePermission::AllowedWithAuthority;
  Parts parts = standard_grants(fixture);
  for (int i = 0; i < 2; ++i) {
    parts.grants.push_back(child_grant(fixture, parts, fixture.member, AuthorityAction::OverridePolicy, {"power"}));
  }
  AuthorityLedger ledger;
  REQUIRE(build_ledger(fixture, parts, ledger));
  for (const AuthorityGrant& grant : parts.grants) {
    EffectivePolicyInput input = fixture.input();
    input.authority = &ledger;
    input.membership = &fixture.membership;
    input.accepted_bundles.push_back(fixture.global_bundle({rule}, Generation{1}));
    input.overrides.push_back(make_override(fixture.ids, fixture.federation, fixture.member, fixture.site, rule,
                                            input.accepted_bundles[0], Generation{1}, int_value(90), "operator",
                                            "delegated exception", grant.id));
    auto compiled = compile_effective_policy(input);
    REQUIRE(compiled.ok());
    const EffectiveEntry entry = explain_subject(*compiled, "power", "max_kw");
    CHECK(entry.state == EntryState::Overridden);
    CHECK_EQ(entry.override_authority.to_string(), grant.id.to_string());
  }
}

GPF_TEST(effective, a_cited_grant_has_to_be_an_override_right_in_scope) {
  SiteFixture fixture;
  const MemberId stranger = make_member(fixture.ids);
  Rule rule = make_rule(fixture.ids, "power", "max_kw", int_value(100), RuleClass::Mandatory);
  rule.override_permission = OverridePermission::Allowed;
  Parts parts = standard_grants(fixture);
  const AuthorityGrant right = child_grant(fixture, parts, fixture.member, AuthorityAction::OverridePolicy, {"power"});
  const AuthorityGrant other_action = child_grant(fixture, parts, fixture.member, AuthorityAction::PublishPolicy, {"power"});
  const AuthorityGrant other_domain = child_grant(fixture, parts, fixture.member, AuthorityAction::OverridePolicy, {"cooling"});
  const AuthorityGrant other_member = child_grant(fixture, parts, stranger, AuthorityAction::OverridePolicy, {"power"});
  parts.grants = {right, other_action, other_domain, other_member};
  AuthorityLedger ledger;
  REQUIRE(build_ledger(fixture, parts, ledger));
  for (const AuthorityGrant& grant : parts.grants) {
    EffectivePolicyInput input = fixture.input();
    input.authority = &ledger;
    input.membership = &fixture.membership;
    input.accepted_bundles.push_back(fixture.global_bundle({rule}, Generation{1}));
    input.overrides.push_back(make_override(fixture.ids, fixture.federation, fixture.member, fixture.site, rule,
                                            input.accepted_bundles[0], Generation{1}, int_value(90), "operator",
                                            "cites a grant", grant.id));
    auto compiled = compile_effective_policy(input);
    REQUIRE(compiled.ok());
    const bool valid = grant.id == right.id;
    CHECK(explain_subject(*compiled, "power", "max_kw").state ==
          (valid ? EntryState::Overridden : EntryState::Active));
    CHECK_EQ(receipts_with(*compiled, ReceiptKind::Rejected, reasons::kOverrideUnauthorized),
             valid ? std::size_t{0} : std::size_t{1});
  }
}

GPF_TEST(effective, the_newest_local_decision_about_a_subject_governs) {
  for (std::uint64_t seed = 1; seed <= 16; ++seed) {
    SiteFixture fixture(seed);
    Rule rule = make_rule(fixture.ids, "power", "max_kw", int_value(100), RuleClass::Mandatory);
    EffectivePolicyInput input = fixture.input();
    input.accepted_bundles.push_back(fixture.global_bundle({rule}, Generation{1}));
    for (std::uint64_t generation = 1; generation <= 3; ++generation) {
      input.overrides.push_back(make_override(fixture.ids, fixture.federation, fixture.member, fixture.site, rule,
                                              input.accepted_bundles[0], Generation{generation},
                                              int_value(static_cast<std::int64_t>(90 + generation)), "operator", "revised"));
    }
    auto compiled = compile_effective_policy(input);
    REQUIRE(compiled.ok());
    const EffectiveEntry entry = explain_subject(*compiled, "power", "max_kw");
    CHECK(entry.state == EntryState::Overridden);
    CHECK(entry.value == int_value(93));
    CHECK_EQ(entry.override_local_generation.value, std::uint64_t{3});

    // Decisions of one local generation: the one that was made last.
    input.overrides.clear();
    for (int minute = 1; minute <= 3; ++minute) {
      input.overrides.push_back(make_override(fixture.ids, fixture.federation, fixture.member, fixture.site, rule,
                                              input.accepted_bundles[0], Generation{1}, int_value(80 + minute), "operator",
                                              "revised", GrantId{}, at(fixture.now.ms + minute * kMinute)));
    }
    auto revised = compile_effective_policy(input);
    REQUIRE(revised.ok());
    CHECK(explain_subject(*revised, "power", "max_kw").value == int_value(83));
  }
}

GPF_TEST(effective, an_unknown_capability_outcome_is_not_read_as_satisfied) {
  EffectiveEntry entry;
  entry.domain = "power";
  entry.subject = "max_kw";
  entry.state = EntryState::Incompatible;
  JsonValue document = entry_to_json(entry);
  CHECK(entry_from_json(document).ok());
  document.set_field("capability_outcome", JsonValue::text("not-an-outcome"));
  CHECK(!entry_from_json(document).ok());
}

GPF_TEST(effective, two_versions_of_one_capability_are_no_answer) {
  for (const bool reversed : {false, true}) {
    SiteFixture fixture;
    Rule rule = make_rule(fixture.ids, "cooling", "mode", text_value("liquid"), RuleClass::Mandatory);
    rule.capability_requirements.push_back(CapabilityRequirement{"cooling.liquid", SemanticVersion{2, 0, 0}, false});
    EffectivePolicyInput input = fixture.input();
    input.capabilities =
        fixture.snapshot(Generation{1}, {{"cooling.liquid", SemanticVersion{1, 0, 0}}, {"cooling.liquid", SemanticVersion{2, 0, 0}}});
    if (reversed) std::reverse(input.capabilities.capabilities.begin(), input.capabilities.capabilities.end());
    input.accepted_bundles.push_back(fixture.global_bundle({rule}, Generation{1}));
    auto compiled = compile_effective_policy(input);
    CHECK(!compiled.ok());
    CHECK_EQ(error_code_name(compiled.error.code), std::string(error_code_name(ErrorCode::DuplicateIdentity)));
  }
}

GPF_TEST(effective, a_receipt_needs_a_reason_code_every_reader_accepts) {
  SiteFixture fixture;
  Receipt receipt;
  receipt.federation = fixture.federation;
  receipt.member = fixture.member;
  receipt.site = fixture.site;
  receipt.reason_code = "operator-note";
  CHECK(validate_receipt(receipt).ok());
  receipt.reason_code = "operator-\xff";
  CHECK(!validate_receipt(receipt).ok());
}

GPF_TEST(effective, two_contents_under_one_bundle_identity_compile_the_same_in_any_order) {
  SiteFixture fixture;
  Rule rule = make_rule(fixture.ids, "power", "max_kw", int_value(100), RuleClass::Mandatory);
  PolicyBundle first = bundle_from(fixture, fixture.operator_member, {rule});
  rule.rationale = "the same value, said differently";
  PolicyBundle second = bundle_from(fixture, fixture.second_operator_member, {rule});
  second.id = first.id;
  REQUIRE(seal_bundle(second).ok());
  EffectivePolicyInput input = fixture.input();
  input.accepted_bundles = {first, second};
  auto forward = compile_effective_policy(input);
  std::reverse(input.accepted_bundles.begin(), input.accepted_bundles.end());
  auto backward = compile_effective_policy(input);
  REQUIRE(forward.ok());
  REQUIRE(backward.ok());
  CHECK_EQ(forward->digest.to_hex(), backward->digest.to_hex());
}

GPF_TEST(effective, a_revoked_newer_generation_does_not_bring_the_older_one_back) {
  SiteFixture fixture;
  Rule older = make_rule(fixture.ids, "power", "max_kw", int_value(100), RuleClass::Mandatory);
  Rule newer = make_rule(fixture.ids, "power", "max_kw", int_value(120), RuleClass::Mandatory);
  EffectivePolicyInput input = fixture.input();
  input.accepted_bundles.push_back(fixture.global_bundle({older}, Generation{1}));
  input.accepted_bundles.push_back(fixture.global_bundle({newer}, Generation{2}));
  Parts parts = standard_grants(fixture);
  parts.revocations.push_back(make_revocation(fixture.ids, fixture.federation, RevocationTarget::Bundle,
                                              input.accepted_bundles[1].id.value, fixture.operator_member,
                                              "federation-operator", GrantId{}, 1, fixture.now));
  AuthorityLedger ledger;
  REQUIRE(build_ledger(fixture, parts, ledger));
  input.authority = &ledger;
  auto compiled = compile_effective_policy(input);
  REQUIRE(compiled.ok());
  CHECK(explain_subject(*compiled, "power", "max_kw").state == EntryState::Revoked);
  CHECK_EQ(compiled->rules_superseded, std::size_t{1});
  CHECK_EQ(receipts_with(*compiled, ReceiptKind::Superseded, reasons::kGenerationSuperseded), std::size_t{1});
}
