// What README "Authority and generation model" and authority.hpp promise about the ledger.

#include "fixtures.hpp"
#include "gpf/authority.hpp"
#include "gpf/runtime.hpp"
#include "gpf/store.hpp"
#include "test_support.hpp"

#include <algorithm>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

using namespace gpf;
using namespace gpf_test;

namespace {

struct Delegation {
  IdGenerator ids{285};
  FederationId federation = make_federation(ids);
  FederationId other_federation = make_federation(ids);
  MemberId root_member = make_member(ids);
  MemberId operator_member = make_member(ids);
  MemberId site_member = make_member(ids);
  SiteId site = make_site(ids);
  Timestamp now = at(100 * kDay);
  MembershipBinding membership{{std::make_pair(site_member, site)}};

  AuthorityLedger ledger() const {
    AuthorityLedger out(federation);
    out.set_root_member(root_member);
    return out;
  }

  AuthorityGrant root(Epoch epoch = Epoch{}) {
    return make_grant(ids, federation, root_member, operator_member, GrantId{}, AuthorityAction::Delegate,
                      RuleScope::federation(), {}, at(0), at(0), epoch);
  }

  // A grant of the operator to the site member directly below the root.
  AuthorityGrant child(const AuthorityGrant& parent, AuthorityAction action, RuleScope scope,
                       std::vector<std::string> domains = {}, Epoch epoch = Epoch{}) {
    return make_grant(ids, federation, operator_member, site_member, parent.id, action, std::move(scope),
                      std::move(domains), at(0), at(0), epoch);
  }

  RevocationRecord revocation(RevocationTarget target, Id128 target_id, MemberId actor, GrantId authority,
                              std::uint64_t sequence) {
    return make_revocation(ids, federation, target, target_id, actor, "operator", authority, sequence, now);
  }

  AuthorityOutcome publish(const AuthorityLedger& held) const {
    return held
        .evaluate(site_member, AuthorityAction::PublishMandatory, RuleScope::federation(), "power", now,
                  &membership)
        .outcome;
  }
};

std::string code_of(const Status& status) { return error_code_name(status.error.code); }

}  // namespace

GPF_TEST(authority, a_grant_of_another_federation_is_refused) {
  Delegation world;
  AuthorityLedger ledger = world.ledger();
  AuthorityGrant foreign_root = world.root();
  foreign_root.federation = world.other_federation;
  REQUIRE(seal_grant(foreign_root).ok());
  CHECK_EQ(code_of(ledger.add_root_grant(foreign_root, world.now)), std::string("invalid-argument"));
  CHECK(ledger.root_grant().is_nil());

  const AuthorityGrant root = world.root();
  REQUIRE(ledger.add_root_grant(root, world.now).ok());
  AuthorityGrant foreign = world.child(root, AuthorityAction::PublishMandatory, RuleScope::federation());
  foreign.federation = world.other_federation;
  REQUIRE(seal_grant(foreign).ok());
  CHECK_EQ(code_of(ledger.add_grant(foreign, world.now)), std::string("invalid-argument"));
  CHECK_EQ(world.publish(ledger), AuthorityOutcome::NoGrant);

  // The same grant in a persisted ledger reaches no root of this federation.
  AuthorityLedger restored = world.ledger();
  REQUIRE(restored.restore({root, foreign}, {}, Epoch{}, world.now).ok());
  CHECK_EQ(world.publish(restored), AuthorityOutcome::BrokenChain);
}

GPF_TEST(authority, a_ledger_with_a_re_established_root_is_restored) {
  Delegation world;
  AuthorityLedger ledger = world.ledger();
  const AuthorityGrant old_root = world.root();
  REQUIRE(ledger.add_root_grant(old_root, world.now).ok());
  const AuthorityGrant old_child =
      world.child(old_root, AuthorityAction::PublishMandatory, RuleScope::federation());
  REQUIRE(ledger.add_grant(old_child, world.now).ok());
  REQUIRE(ledger.add_revocation(world.revocation(RevocationTarget::Rule, make_rule_id(world.ids).value,
                                                 world.root_member, GrantId{}, 7),
                                world.now)
              .ok());
  REQUIRE(ledger.advance_epoch(world.now).ok());
  const AuthorityGrant new_root = world.root(ledger.epoch());
  REQUIRE(ledger.add_root_grant(new_root, world.now).ok());
  const AuthorityGrant new_child =
      world.child(new_root, AuthorityAction::PublishMandatory, RuleScope::federation(), {}, ledger.epoch());
  REQUIRE(ledger.add_grant(new_child, world.now).ok());
  REQUIRE(ledger.verify_chain(new_child.id, world.now).granted());

  std::vector<AuthorityGrant> reversed = ledger.grants();
  std::reverse(reversed.begin(), reversed.end());
  for (const std::vector<AuthorityGrant>& grants : {ledger.grants(), reversed}) {
    AuthorityLedger restored = world.ledger();
    const Status status = restored.restore(grants, ledger.revocations(), ledger.epoch(), world.now);
    CHECK_EQ(code_of(status), std::string("ok"));
    CHECK_EQ(restored.root_grant().to_string(), new_root.id.to_string());
    CHECK_EQ(restored.epoch().value, std::uint64_t{1});
    CHECK_EQ(restored.grants().size(), std::size_t{4});
    CHECK(restored.verify_chain(new_child.id, world.now).granted());
    CHECK_EQ(restored.verify_chain(old_child.id, world.now).outcome, AuthorityOutcome::EpochFenced);
    CHECK_EQ(restored.verify_chain(old_root.id, world.now).outcome, AuthorityOutcome::EpochFenced);
    // The last revocation sequence came back as well: a replay stays a replay.
    CHECK_EQ(code_of(restored.add_revocation(world.revocation(RevocationTarget::Rule,
                                                              make_rule_id(world.ids).value,
                                                              world.root_member, GrantId{}, 7),
                                             world.now)),
             std::string("reordered"));
  }
}

GPF_TEST(authority, a_coordinator_with_a_re_established_root_opens_again) {
  Delegation world;
  const TempDirectory directory("authority-reopen");
  FederationConfig config;
  config.federation = world.federation;
  config.root_member = world.root_member;
  config.coordinator_site = world.site;
  config.store_directory = directory.child("coordinator");
  const AuthorityGrant old_root = world.root();
  const AuthorityGrant new_root = world.root(Epoch{1});
  {
    auto runtime = FederationRuntime::open(config);
    REQUIRE(runtime.ok());
    REQUIRE((*runtime)->add_root_grant(old_root, world.now).ok());
    REQUIRE((*runtime)->shutdown().ok());
  }
  {
    StoreOpenOptions options;
    options.directory = config.store_directory;
    auto store = DurableStore::open(options);
    REQUIRE(store.ok());
    REQUIRE(store->append(StoreRecordKind::AuthorityEpochAdvanced, encode_epoch_record(Epoch{1}), world.now).ok());
    REQUIRE(store->close().ok());
  }
  {
    auto runtime = FederationRuntime::open(config);
    REQUIRE(runtime.ok());
    REQUIRE((*runtime)->add_root_grant(new_root, world.now).ok());
    REQUIRE((*runtime)->shutdown().ok());
  }
  auto runtime = FederationRuntime::open(config);
  if (!runtime.ok()) NOTE("open: " + runtime.error.to_string());
  REQUIRE(runtime.ok());
  CHECK_EQ((*runtime)->ledger().root_grant().to_string(), new_root.id.to_string());
  CHECK((*runtime)->ledger().verify_chain(new_root.id, world.now).granted());
  CHECK((*runtime)->shutdown().ok());
}

GPF_TEST(authority, a_refused_restore_leaves_no_authority_behind) {
  Delegation world;
  const AuthorityGrant root = world.root();
  const AuthorityGrant honest =
      world.child(root, AuthorityAction::PublishMandatory, RuleScope::for_members({world.site_member}));
  AuthorityGrant widened = honest;
  widened.scope = RuleScope::federation();  // the digest still belongs to the member scope

  AuthorityLedger empty = world.ledger();
  CHECK_EQ(code_of(empty.restore({root, widened}, {}, Epoch{}, world.now)), std::string("integrity-failure"));
  CHECK_EQ(world.publish(empty), AuthorityOutcome::NoGrant);
  CHECK(empty.grants().empty());
  CHECK(empty.root_grant().is_nil());

  // A ledger that was in use keeps what it had, revocations and epoch included.
  AuthorityLedger used = world.ledger();
  REQUIRE(used.add_root_grant(root, world.now).ok());
  REQUIRE(used.add_grant(honest, world.now).ok());
  REQUIRE(used.add_revocation(world.revocation(RevocationTarget::Grant, honest.id.value, world.root_member,
                                               GrantId{}, 3),
                              world.now)
              .ok());
  std::vector<RevocationRecord> unordered;
  unordered.push_back(world.revocation(RevocationTarget::Rule, make_rule_id(world.ids).value,
                                       world.root_member, GrantId{}, 5));
  unordered.push_back(world.revocation(RevocationTarget::Rule, make_rule_id(world.ids).value,
                                       world.root_member, GrantId{}, 4));
  CHECK_EQ(code_of(used.restore({root, honest}, unordered, Epoch{9}, world.now)), std::string("reordered"));
  CHECK_EQ(used.epoch().value, std::uint64_t{0});
  CHECK_EQ(used.revocations().size(), std::size_t{1});
  CHECK(used.is_grant_revoked(honest.id, world.now));
}

GPF_TEST(authority, a_plan_applied_again_after_an_epoch_advance_changes_nothing) {
  Delegation world;
  AuthorityLedger ledger = world.ledger();
  const AuthorityGrant old_root = world.root();
  const AuthorityGrant old_child =
      world.child(old_root, AuthorityAction::PublishMandatory, RuleScope::federation());
  REQUIRE(ledger.add_root_grant(old_root, world.now).ok());
  REQUIRE(ledger.add_grant(old_child, world.now).ok());
  REQUIRE(ledger.advance_epoch(world.now).ok());

  CHECK(ledger.add_root_grant(old_root, world.now).ok());
  CHECK(ledger.add_grant(old_child, world.now).ok());
  CHECK_EQ(ledger.grants().size(), std::size_t{2});
  CHECK_EQ(ledger.verify_chain(old_root.id, world.now).outcome, AuthorityOutcome::EpochFenced);

  // The identity of a known grant is taken, also for a root of the new epoch.
  AuthorityGrant borrowed = world.root(ledger.epoch());
  borrowed.id = old_child.id;
  REQUIRE(seal_grant(borrowed).ok());
  CHECK_EQ(code_of(ledger.add_root_grant(borrowed, world.now)), std::string("already-exists"));
  CHECK_EQ(ledger.grants().size(), std::size_t{2});

  // The deliberate recovery still works.
  const AuthorityGrant new_root = world.root(ledger.epoch());
  REQUIRE(ledger.add_root_grant(new_root, world.now).ok());
  CHECK(ledger.verify_chain(new_root.id, world.now).granted());
}

GPF_TEST(authority, a_grant_with_an_open_epoch_is_idempotent_in_every_epoch) {
  Delegation world;
  AuthorityLedger ledger = world.ledger();
  REQUIRE(ledger.advance_epoch(world.now).ok());
  const AuthorityGrant root = world.root();  // authority epoch left open, as a plan does
  const AuthorityGrant child = world.child(root, AuthorityAction::PublishMandatory, RuleScope::federation());
  for (int round = 0; round < 2; ++round) {
    CHECK_EQ(code_of(ledger.add_root_grant(root, world.now)), std::string("ok"));
    CHECK_EQ(code_of(ledger.add_grant(child, world.now)), std::string("ok"));
  }
  CHECK_EQ(ledger.grants().size(), std::size_t{2});
  CHECK_EQ(world.publish(ledger), AuthorityOutcome::Granted);
}

GPF_TEST(authority, a_delegated_revocation_is_resolved_with_the_membership) {
  Delegation world;
  AuthorityLedger ledger = world.ledger();
  const AuthorityGrant root = world.root();
  REQUIRE(ledger.add_root_grant(root, world.now).ok());
  const AuthorityGrant middle =
      world.child(root, AuthorityAction::Delegate, RuleScope::for_members({world.site_member}));
  REQUIRE(ledger.add_grant(middle, world.now).ok());
  const RuleScope site_scope = RuleScope::for_sites({world.site});
  const AuthorityGrant revoker = make_grant(world.ids, world.federation, world.site_member, world.site_member,
                                            middle.id, AuthorityAction::Revoke, site_scope);
  const AuthorityGrant target = make_grant(world.ids, world.federation, world.site_member, world.site_member,
                                           middle.id, AuthorityAction::OverridePolicy, site_scope);
  REQUIRE(ledger.add_grant(revoker, world.now, &world.membership).ok());
  REQUIRE(ledger.add_grant(target, world.now, &world.membership).ok());
  const RevocationRecord record =
      world.revocation(RevocationTarget::Grant, target.id.value, world.site_member, revoker.id, 1);
  // Without the membership truth the chain of the revoker cannot be established.
  CHECK_EQ(code_of(ledger.add_revocation(record, world.now)), std::string("unauthorized"));
  CHECK_EQ(code_of(ledger.add_revocation(record, world.now, &world.membership)), std::string("ok"));
  CHECK(ledger.is_grant_revoked(target.id, world.now));
}

GPF_TEST(authority, a_delegated_revocation_stays_inside_its_conflict_domains) {
  Delegation world;
  AuthorityLedger ledger = world.ledger();
  const AuthorityGrant root = world.root();
  REQUIRE(ledger.add_root_grant(root, world.now).ok());
  const RuleScope everywhere = RuleScope::federation();
  const AuthorityGrant revoker = world.child(root, AuthorityAction::Revoke, everywhere, {"power"});
  const AuthorityGrant power = world.child(root, AuthorityAction::PublishPolicy, everywhere, {"power"});
  const AuthorityGrant cooling = world.child(root, AuthorityAction::PublishPolicy, everywhere, {"cooling"});
  const AuthorityGrant both = world.child(root, AuthorityAction::PublishPolicy, everywhere, {"power", "cooling"});
  const AuthorityGrant all = world.child(root, AuthorityAction::PublishPolicy, everywhere);
  for (const AuthorityGrant& grant : {revoker, power, cooling, both, all}) {
    REQUIRE(ledger.add_grant(grant, world.now).ok());
  }
  for (const GrantId outside : {cooling.id, both.id, all.id, root.id}) {
    const RevocationRecord record =
        world.revocation(RevocationTarget::Grant, outside.value, world.site_member, revoker.id, 1);
    CHECK_EQ(code_of(ledger.add_revocation(record, world.now)), std::string("forbidden"));
    CHECK(!ledger.is_grant_revoked(outside, world.now));
  }
  const RevocationRecord inside =
      world.revocation(RevocationTarget::Grant, power.id.value, world.site_member, revoker.id, 1);
  CHECK_EQ(code_of(ledger.add_revocation(inside, world.now)), std::string("ok"));
}

GPF_TEST(authority, a_delegated_revocation_needs_a_target_whose_scope_is_known) {
  Delegation world;
  AuthorityLedger ledger = world.ledger();
  const AuthorityGrant root = world.root();
  REQUIRE(ledger.add_root_grant(root, world.now).ok());
  const AuthorityGrant revoker =
      world.child(root, AuthorityAction::Revoke, RuleScope::for_members({world.site_member}));
  REQUIRE(ledger.add_grant(revoker, world.now).ok());
  const AuthorityGrant later = world.child(root, AuthorityAction::PublishMandatory, RuleScope::federation());
  CHECK_EQ(code_of(ledger.add_revocation(
               world.revocation(RevocationTarget::Grant, later.id.value, world.site_member, revoker.id, 1),
               world.now)),
           std::string("not-found"));
  REQUIRE(ledger.add_grant(later, world.now).ok());
  CHECK_EQ(world.publish(ledger), AuthorityOutcome::Granted);
  // The root member is not bound to a scope and may revoke ahead of the grant.
  const AuthorityGrant announced = world.child(root, AuthorityAction::PublishPolicy, RuleScope::federation());
  CHECK(ledger
            .add_revocation(world.revocation(RevocationTarget::Grant, announced.id.value, world.root_member,
                                             GrantId{}, 2),
                            world.now)
            .ok());
}

GPF_TEST(authority, one_revocation_identity_names_one_revocation) {
  Delegation world;
  AuthorityLedger ledger = world.ledger();
  const AuthorityGrant root = world.root();
  REQUIRE(ledger.add_root_grant(root, world.now).ok());
  const RevocationRecord first = world.revocation(RevocationTarget::Rule, make_rule_id(world.ids).value,
                                                  world.root_member, GrantId{}, 1);
  REQUIRE(ledger.add_revocation(first, world.now).ok());
  // A journal keeps the first record of an identity only, so the second one would be lost on restart.
  RevocationRecord second =
      world.revocation(RevocationTarget::Grant, root.id.value, world.root_member, GrantId{}, 2);
  second.id = first.id;
  REQUIRE(seal_revocation(second).ok());
  CHECK_EQ(code_of(ledger.add_revocation(second, world.now)), std::string("already-exists"));
  CHECK(!ledger.is_grant_revoked(root.id, world.now));

  AuthorityLedger restored = world.ledger();
  CHECK_EQ(code_of(restored.restore({root}, {first, second}, Epoch{}, world.now)),
           std::string("duplicate-identity"));
}

GPF_TEST(authority, a_value_no_record_can_carry_is_refused) {
  Delegation world;
  AuthorityLedger ledger = world.ledger();
  const AuthorityGrant root = world.root();
  REQUIRE(ledger.add_root_grant(root, world.now).ok());
  const auto rule_revocation = [&](std::uint64_t sequence) {
    return world.revocation(RevocationTarget::Rule, make_rule_id(world.ids).value, world.root_member,
                            GrantId{}, sequence);
  };
  for (const std::uint64_t sequence : {UINT64_MAX, static_cast<std::uint64_t>(INT64_MAX) + 1}) {
    CHECK(!ledger.add_revocation(rule_revocation(sequence), world.now).ok());
  }
  RevocationRecord wrong_epoch = rule_revocation(1);
  wrong_epoch.authority_epoch = Epoch{UINT64_MAX};
  REQUIRE(seal_revocation(wrong_epoch).ok());
  CHECK(!ledger.add_revocation(wrong_epoch, world.now).ok());
  AuthorityGrant far = world.child(root, AuthorityAction::PublishPolicy, RuleScope::federation());
  far.authority_epoch = Epoch{UINT64_MAX};
  REQUIRE(seal_grant(far).ok());
  CHECK(!validate_grant(far).ok());

  // The sequence did not move, and the largest value that is accepted survives the record.
  CHECK(ledger.add_revocation(rule_revocation(1), world.now).ok());
  const RevocationRecord largest = rule_revocation(static_cast<std::uint64_t>(INT64_MAX));
  REQUIRE(ledger.add_revocation(largest, world.now).ok());
  auto parsed = JsonValue::parse(revocation_to_json(largest).dump());
  REQUIRE(parsed.ok());
  auto reread = revocation_from_json(*parsed);
  REQUIRE(reread.ok());
  CHECK_EQ(reread->sequence.value, static_cast<std::uint64_t>(INT64_MAX));
}

GPF_TEST(authority, a_restored_grant_needs_the_holder_of_its_parent_as_grantor) {
  Delegation world;
  const AuthorityGrant root = world.root();
  // Issued by the site member to itself, below a grant that only the operator holds.
  const AuthorityGrant forged = make_grant(world.ids, world.federation, world.site_member, world.site_member,
                                           root.id, AuthorityAction::PublishMandatory, RuleScope::federation());
  AuthorityLedger ledger = world.ledger();
  REQUIRE(ledger.restore({root, forged}, {}, Epoch{}, world.now).ok());
  CHECK_EQ(world.publish(ledger), AuthorityOutcome::BrokenChain);
}

GPF_TEST(authority, a_restored_root_follows_the_rules_of_a_root) {
  Delegation world;
  // A root that carries a publication right instead of delegate.
  const AuthorityGrant publisher_root =
      make_grant(world.ids, world.federation, world.root_member, world.site_member, GrantId{},
                 AuthorityAction::PublishMandatory, RuleScope::federation());
  AuthorityLedger first = world.ledger();
  (void)first.restore({publisher_root}, {}, Epoch{}, world.now);
  CHECK(world.publish(first) != AuthorityOutcome::Granted);
  // A root issued by a member that is not the configured trust anchor.
  const AuthorityGrant usurped = make_grant(world.ids, world.federation, world.site_member, world.site_member,
                                            GrantId{}, AuthorityAction::Delegate, RuleScope::federation());
  const AuthorityGrant below = make_grant(world.ids, world.federation, world.site_member, world.site_member,
                                          usurped.id, AuthorityAction::PublishMandatory,
                                          RuleScope::federation());
  AuthorityLedger second = world.ledger();
  (void)second.restore({usurped, below}, {}, Epoch{}, world.now);
  CHECK(world.publish(second) != AuthorityOutcome::Granted);
}

GPF_TEST(authority, a_ledger_holds_no_more_than_its_readers_accept) {
  Delegation world;
  const AuthorityGrant root = world.root();
  std::vector<AuthorityGrant> grants{root};
  while (grants.size() < limits::kMaxGrantsPerFederation) {
    grants.push_back(world.child(root, AuthorityAction::PublishPolicy, RuleScope::federation()));
  }
  std::vector<RevocationRecord> revocations;
  while (revocations.size() < limits::kMaxRevocations) {
    revocations.push_back(world.revocation(RevocationTarget::Rule, make_rule_id(world.ids).value,
                                           world.root_member, GrantId{}, revocations.size() + 1));
  }
  AuthorityLedger ledger = world.ledger();
  REQUIRE(ledger.restore(grants, revocations, Epoch{}, world.now).ok());
  CHECK_EQ(code_of(ledger.add_grant(
               world.child(root, AuthorityAction::PublishPolicy, RuleScope::federation()), world.now)),
           std::string("too-large"));
  CHECK_EQ(code_of(ledger.add_revocation(
               world.revocation(RevocationTarget::Rule, make_rule_id(world.ids).value, world.root_member,
                                GrantId{}, revocations.size() + 1),
               world.now)),
           std::string("too-large"));
  // A grant that is there already is still the same grant.
  CHECK(ledger.add_grant(grants.back(), world.now).ok());
}

// Control: every outcome at every depth of a chain, to the millisecond.
GPF_TEST(authority, control_every_outcome_is_reported_at_every_depth) {
  Delegation world;
  constexpr std::size_t kDepth = 4;
  const auto build = [&](std::size_t broken, const auto& change) {
    std::vector<AuthorityGrant> chain;
    for (std::size_t i = 0; i < kDepth; ++i) {
      AuthorityGrant grant = make_grant(
          world.ids, world.federation, i == 0 ? world.root_member : world.operator_member,
          i + 1 == kDepth ? world.site_member : world.operator_member, i == 0 ? GrantId{} : chain.back().id,
          i + 1 == kDepth ? AuthorityAction::PublishMandatory : AuthorityAction::Delegate,
          RuleScope::federation());
      if (i == broken) change(grant);
      (void)seal_grant(grant);
      chain.push_back(grant);
    }
    return chain;
  };
  const auto outcome = [&](const std::vector<AuthorityGrant>& chain, std::vector<RevocationRecord> records,
                           Timestamp now) {
    AuthorityLedger ledger = world.ledger();
    if (!ledger.restore(chain, std::move(records), Epoch{}, now).ok()) return AuthorityOutcome::NoGrant;
    return ledger.verify_chain(chain.back().id, now).outcome;
  };
  for (std::size_t depth = 0; depth < kDepth; ++depth) {
    const auto early = build(depth, [&](AuthorityGrant& grant) { grant.not_before = world.now; });
    CHECK_EQ(outcome(early, {}, world.now), AuthorityOutcome::Granted);
    CHECK_EQ(outcome(early, {}, at(world.now.ms - 1)), AuthorityOutcome::NotYetValid);
    const auto late = build(depth, [&](AuthorityGrant& grant) { grant.not_after = world.now; });
    CHECK_EQ(outcome(late, {}, at(world.now.ms - 1)), AuthorityOutcome::Granted);
    CHECK_EQ(outcome(late, {}, world.now), AuthorityOutcome::Expired);
    const auto fenced = build(depth, [&](AuthorityGrant& grant) { grant.authority_epoch = Epoch{3}; });
    CHECK_EQ(outcome(fenced, {}, world.now), AuthorityOutcome::EpochFenced);
    const auto plain = build(kDepth, [](AuthorityGrant&) {});
    CHECK_EQ(outcome(plain,
                     {world.revocation(RevocationTarget::Grant, plain[depth].id.value, world.root_member,
                                       GrantId{}, 1)},
                     world.now),
             AuthorityOutcome::Revoked);
    if (depth == 0) continue;
    const auto dangling = build(depth, [&](AuthorityGrant& grant) { grant.parent = make_grant_id(world.ids); });
    CHECK_EQ(outcome(dangling, {}, world.now), AuthorityOutcome::BrokenChain);
  }
  // Two grants that name each other as parent end in a broken chain, not in an endless walk.
  auto circle = build(kDepth, [](AuthorityGrant&) {});
  circle[1].parent = circle[2].id;
  REQUIRE(seal_grant(circle[1]).ok());
  CHECK_EQ(outcome(circle, {}, world.now), AuthorityOutcome::BrokenChain);
}
