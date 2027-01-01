// The promises of the federation coordinator: who may publish and revoke what, what is durable before
// it is told to anybody, what a site receives on a sync, and how a session ends.
#include "contract/federation_kit.hpp"
#include "test_support.hpp"

#include <string>
#include <thread>
#include <vector>

using namespace gpf;
using namespace gpf_test;

// ---- Publication -----------------------------------------------------------------------

GPF_TEST(federation, a_publisher_stays_inside_the_conflict_domains_of_its_grant) {
  World world("domains");
  REQUIRE(world.open().ok());
  const std::vector<std::string> power{"power"};
  REQUIRE(world.runtime->add_grant(world.right(world.first, AuthorityAction::PublishMandatory, power),
                                   world.now, &world.membership).ok());
  REQUIRE(world.runtime->add_grant(world.right(world.first, AuthorityAction::PublishPolicy, power),
                                   world.now, &world.membership).ok());
  const Rule inside = make_rule(world.ids, "power", "max_kw", int_value(1), RuleClass::Mandatory);
  const Rule outside = make_rule(world.ids, "cooling", "target_c", int_value(1), RuleClass::Mandatory);
  std::string reason;
  const Status widened = world.publish(world.bundle(world.first, {inside, outside}), &reason);
  CHECK(!widened.ok());
  CHECK_EQ(reason, std::string("publish-mandatory:domain-not-covered"));
  const Rule plain = make_rule(world.ids, "power", "floor_kw", int_value(1));
  const Rule plain_outside = make_rule(world.ids, "cooling", "floor_c", int_value(1));
  CHECK(!world.publish(world.bundle(world.first, {plain, plain_outside}), &reason).ok());
  CHECK_EQ(reason, std::string("publish-policy:domain-not-covered"));
  CHECK_EQ(world.runtime->status().published_bundles, std::size_t{0});
  CHECK(world.publish(world.bundle(world.first, {inside, plain}), &reason).ok());
  CHECK_EQ(reason, std::string("published"));
}

GPF_TEST(federation, the_order_of_scope_targets_does_not_restart_the_generations) {
  World world("scope-order");
  REQUIRE(world.open().ok());
  REQUIRE(world.admit(world.first).ok());
  const RuleScope inner = RuleScope::for_members({world.member});
  std::vector<PolicyBundle> bundles;
  for (int i = 0; i < 2; ++i) {
    PolicyBundle bundle = world.bundle(
        world.first,
        {make_rule(world.ids, "power", "subject_" + std::to_string(i), int_value(i), RuleClass::Default, inner)},
        RuleScope::for_members({world.member, world.other_member}));
    // Written the other way round than it is stored.
    std::swap(bundle.scope.members.front(), bundle.scope.members.back());
    bundles.push_back(bundle);
  }
  std::string reason;
  REQUIRE(world.publish(bundles[0]).ok());
  REQUIRE(world.publish(bundles[1]).ok());
  const std::vector<PolicyBundle> published = world.runtime->bundles();
  REQUIRE(published.size() == 2);
  CHECK_EQ(published[0].global_generation.value, std::uint64_t{1});
  CHECK_EQ(published[1].global_generation.value, std::uint64_t{2});
  CHECK(world.publish(bundles[0], &reason).ok());
  CHECK_EQ(reason, std::string("already-published"));
}

GPF_TEST(federation, a_plan_with_a_revocation_is_applied_again_after_a_restart) {
  World world("replan");
  REQUIRE(world.open().ok());
  const AuthorityGrant grant = world.right(world.first, AuthorityAction::PublishPolicy);
  const PolicyBundle bundle = world.small_bundle(world.first, "max_kw");
  const RevocationRecord revoked =
      world.revocation(RevocationTarget::Grant, grant.id.value, 1, world.root);
  const auto apply_plan = [&] {
    const Status granted = world.runtime->add_grant(grant, world.now, &world.membership);
    if (!granted.ok()) return granted;
    const Status published = world.publish(bundle);
    if (!published.ok()) return published;
    return world.runtime->revoke(revoked, world.now, &world.membership);
  };
  REQUIRE(apply_plan().ok());
  const std::uintmax_t journal = world.journal_bytes();
  REQUIRE(world.open().ok());
  const Status again = apply_plan();
  if (!again.ok()) NOTE(again.error.to_string());
  CHECK(again.ok());
  CHECK_EQ(world.runtime->status().published_bundles, std::size_t{1});
  CHECK_EQ(world.runtime->status().revocations, std::size_t{1});
  CHECK_EQ(world.journal_bytes(), journal);
  // A revocation that is not the same one is still held to the order.
  CHECK(!world.runtime->revoke(world.revocation(RevocationTarget::Bundle, bundle.id.value, 1, world.root),
                               world.now, &world.membership).ok());
}

GPF_TEST(federation, a_bundle_nobody_could_read_back_is_refused_and_the_store_stays_usable) {
  World world("unreadable");
  REQUIRE(world.open().ok());
  REQUIRE(world.admit(world.first).ok());
  std::vector<Rule> rules;
  for (int i = 0; i < 2100; ++i) {
    Rule rule = make_rule(world.ids, "power", "subject_" + std::to_string(i), int_value(1));
    for (int c = 0; c < 32; ++c) {
      rule.capability_requirements.push_back(
          CapabilityRequirement{"capability." + std::to_string(c), SemanticVersion{1, 0, 0}, false});
    }
    rules.push_back(std::move(rule));
  }
  CHECK(!world.publish(world.bundle(world.first, std::move(rules))).ok());
  CHECK_EQ(world.runtime->status().published_bundles, std::size_t{0});
  CHECK(world.publish(world.small_bundle(world.first, "max_kw")).ok());
  const Status reopened = world.open();
  if (!reopened.ok()) NOTE(reopened.error.to_string());
  REQUIRE(reopened.ok());
  CHECK_EQ(world.runtime->status().published_bundles, std::size_t{1});
}

// ---- Authority and its journal ---------------------------------------------------------

GPF_TEST(federation, a_grant_the_ledger_sealed_itself_survives_a_restart) {
  World world("unsealed-grant");
  REQUIRE(world.open().ok());
  AuthorityGrant grant = world.right(world.first, AuthorityAction::PublishPolicy);
  grant.digest = Digest{};
  CHECK(world.runtime->add_grant(grant, world.now, &world.membership).ok());
  const Status reopened = world.open();
  if (!reopened.ok()) NOTE(reopened.error.to_string());
  REQUIRE(reopened.ok());
  CHECK(world.publish(world.small_bundle(world.first, "max_kw")).ok());
}

GPF_TEST(federation, a_revocation_the_ledger_sealed_itself_survives_a_restart) {
  World world("unsealed-revocation");
  REQUIRE(world.open().ok());
  const AuthorityGrant grant = world.right(world.first, AuthorityAction::PublishPolicy);
  REQUIRE(world.runtime->add_grant(grant, world.now, &world.membership).ok());
  RevocationRecord record = world.revocation(RevocationTarget::Grant, grant.id.value, 1, world.root);
  record.digest = Digest{};
  CHECK(world.runtime->revoke(record, world.now, &world.membership).ok());
  const Status reopened = world.open();
  if (!reopened.ok()) NOTE(reopened.error.to_string());
  REQUIRE(reopened.ok());
  CHECK(!world.publish(world.small_bundle(world.first, "max_kw")).ok());
}

GPF_TEST(federation, a_grant_that_was_not_saved_authorizes_nothing) {
  World world("unsaved-grant");
  REQUIRE(world.open().ok());
  const AuthorityGrant grant = world.right(world.first, AuthorityAction::PublishPolicy);
  {
    RefusingJournal refusing(world);
    REQUIRE(refusing.active());
    CHECK(!world.runtime->add_grant(grant, world.now, &world.membership).ok());
  }
  CHECK(!world.publish(world.small_bundle(world.first, "max_kw")).ok());
  CHECK(world.runtime->add_grant(grant, world.now, &world.membership).ok());
  CHECK(world.publish(world.small_bundle(world.first, "min_kw")).ok());
  REQUIRE(world.open().ok());
  CHECK_EQ(world.runtime->status().grants, std::size_t{2});
  CHECK_EQ(world.runtime->status().published_bundles, std::size_t{1});
}

GPF_TEST(federation, a_revocation_that_was_not_saved_can_be_issued_again) {
  World world("unsaved-revocation");
  REQUIRE(world.open().ok());
  const AuthorityGrant grant = world.right(world.first, AuthorityAction::PublishPolicy);
  REQUIRE(world.runtime->add_grant(grant, world.now, &world.membership).ok());
  const RevocationRecord record = world.revocation(RevocationTarget::Grant, grant.id.value, 1, world.root);
  {
    RefusingJournal refusing(world);
    REQUIRE(refusing.active());
    CHECK(!world.runtime->revoke(record, world.now, &world.membership).ok());
  }
  CHECK(world.runtime->revoke(record, world.now, &world.membership).ok());
  REQUIRE(world.open().ok());
  CHECK_EQ(world.runtime->status().revocations, std::size_t{1});
  CHECK(!world.publish(world.small_bundle(world.first, "max_kw")).ok());
}

GPF_TEST(federation, a_delegated_revocation_stays_inside_its_grant) {
  World world("revoke-scope");
  REQUIRE(world.open().ok());
  REQUIRE(world.admit(world.first).ok());
  const RuleScope mine = RuleScope::for_members({world.member});
  const RuleScope theirs = RuleScope::for_members({world.other_member});
  const PolicyBundle covered = world.bundle(
      world.first, {make_rule(world.ids, "power", "max_kw", int_value(1), RuleClass::Default, mine)}, mine);
  const PolicyBundle foreign = world.bundle(
      world.first, {make_rule(world.ids, "power", "max_kw", int_value(1), RuleClass::Default, theirs)}, theirs);
  const PolicyBundle other_domain = world.bundle(
      world.first, {make_rule(world.ids, "cooling", "target_c", int_value(1), RuleClass::Default, mine)}, mine);
  REQUIRE(world.publish(covered).ok());
  REQUIRE(world.publish(foreign).ok());
  REQUIRE(world.publish(other_domain).ok());
  const AuthorityGrant authority = world.right(world.member, AuthorityAction::Revoke, {"power"}, mine);
  REQUIRE(world.runtime->add_grant(authority, world.now, &world.membership).ok());
  const auto revoke = [&](RevocationTarget target, Id128 id, std::uint64_t sequence) {
    return world.runtime->revoke(world.revocation(target, id, sequence, world.member, authority.id), world.now,
                                 &world.membership);
  };
  CHECK(!revoke(RevocationTarget::Bundle, foreign.id.value, 1).ok());
  CHECK(!revoke(RevocationTarget::Rule, foreign.rules[0].id.value, 2).ok());
  CHECK(!revoke(RevocationTarget::Bundle, other_domain.id.value, 3).ok());
  CHECK_EQ(world.runtime->status().revocations, std::size_t{0});
  CHECK(revoke(RevocationTarget::Bundle, covered.id.value, 4).ok());
  CHECK(revoke(RevocationTarget::Rule, covered.rules[0].id.value, 5).ok());
  // The root member revokes without a delegation, and everywhere.
  CHECK(world.runtime->revoke(world.revocation(RevocationTarget::Bundle, foreign.id.value, 6, world.root),
                              world.now, &world.membership).ok());
}

// ---- Catalog and store -----------------------------------------------------------------

GPF_TEST(federation, a_changed_catalog_survives_a_restart) {
  World world("catalog");
  REQUIRE(world.open().ok());
  const CapabilityCatalog before = make_catalog(Generation{1}, {{"power.metering", SemanticVersion{1, 0, 0}}});
  const CapabilityCatalog after = make_catalog(Generation{1}, {{"power.metering", SemanticVersion{2, 0, 0}}});
  REQUIRE(world.runtime->set_catalog(before, world.now).ok());
  const std::uintmax_t journal = world.journal_bytes();
  REQUIRE(world.runtime->set_catalog(before, world.now).ok());
  CHECK_EQ(world.journal_bytes(), journal);
  REQUIRE(world.runtime->set_catalog(after, world.now).ok());
  CHECK(world.runtime->catalog().capabilities == after.capabilities);
  REQUIRE(world.open().ok());
  CHECK(world.runtime->catalog().capabilities == after.capabilities);
}

GPF_TEST(federation, a_catalog_that_was_not_saved_is_not_told) {
  World world("unsaved-catalog");
  REQUIRE(world.open().ok());
  REQUIRE(world.runtime->set_catalog(make_catalog(Generation{1}, {}), world.now).ok());
  {
    RefusingJournal refusing(world);
    REQUIRE(refusing.active());
    CHECK(!world.runtime->set_catalog(make_catalog(Generation{2}, {}), world.now).ok());
  }
  CHECK_EQ(world.runtime->catalog().generation.value, std::uint64_t{1});
  Peer peer(world);
  auto answer = peer.sync(0);
  REQUIRE(answer.ok());
  CHECK_EQ(answer->catalog.generation.value, std::uint64_t{1});
  CHECK(peer.finish().ok());
}

GPF_TEST(federation, a_coordinator_without_a_catalog_says_so) {
  World world("no-catalog");
  REQUIRE(world.open().ok());
  Peer peer(world);
  auto welcome = peer.ask(MessageType::Hello, 1, hello_to_json(world.hello()));
  REQUIRE(welcome.ok());
  auto parsed = welcome_from_json(welcome->body);
  REQUIRE(parsed.ok());
  CHECK(!parsed->has_catalog);
  auto answer = peer.sync(0);
  REQUIRE(answer.ok());
  CHECK(!answer->has_catalog);
  CHECK(peer.finish().ok());
}

GPF_TEST(federation, the_store_of_another_federation_is_not_served) {
  World world("foreign-store");
  REQUIRE(world.open().ok());
  const FederationId original = world.config.federation;
  world.runtime.reset();
  world.config.federation = make_federation(world.ids);
  auto foreign = FederationRuntime::open(world.config);
  CHECK(!foreign.ok());
  world.config.federation = original;
  CHECK(world.open().ok());
}

GPF_TEST(federation, a_compacted_store_gives_everything_back) {
  World world("compacted");
  REQUIRE(world.open().ok());
  REQUIRE(world.admit(world.first).ok());
  REQUIRE(world.runtime->set_catalog(make_catalog(Generation{3}, {}), world.now).ok());
  REQUIRE(world.publish(world.small_bundle(world.first, "max_kw")).ok());
  world.runtime.reset();
  {
    StoreOpenOptions options;
    options.directory = world.config.store_directory;
    auto store = DurableStore::open(options);
    REQUIRE(store.ok());
    auto state = replay_records(store->identity(), store->records());
    REQUIRE(state.ok());
    REQUIRE(store->compact(site_state_to_json(*state).dump(true), world.now).ok());
    REQUIRE(store->close().ok());
  }
  REQUIRE(world.open().ok());
  CHECK_EQ(world.runtime->status().published_bundles, std::size_t{1});
  CHECK_EQ(world.runtime->status().grants, std::size_t{3});
  CHECK_EQ(world.runtime->catalog().generation.value, std::uint64_t{3});
  // What is published on top of the snapshot continues its generations and is there after a restart.
  CHECK(world.publish(world.small_bundle(world.first, "min_kw")).ok());
  REQUIRE(world.open().ok());
  const std::vector<PolicyBundle> published = world.runtime->bundles();
  REQUIRE(published.size() == 2);
  CHECK_EQ(published[1].global_generation.value, std::uint64_t{2});
}

GPF_TEST(federation, two_stores_do_not_share_one_identity_by_default) {
  std::vector<std::string> identities;
  for (int i = 0; i < 2; ++i) {
    World world("identity");
    world.config.id_seed = FederationConfig{}.id_seed;
    REQUIRE(world.open().ok());
    world.runtime.reset();
    StoreOpenOptions options;
    options.directory = world.config.store_directory;
    auto store = DurableStore::open(options);
    REQUIRE(store.ok());
    identities.push_back(store->identity().id.to_string());
  }
  CHECK(identities[0] != identities[1]);
}

// ---- Sync ------------------------------------------------------------------------------

GPF_TEST(federation, a_site_receives_the_publications_of_every_publisher) {
  World world("publishers");
  REQUIRE(world.open().ok());
  REQUIRE(world.admit(world.first).ok());
  REQUIRE(world.admit(world.second).ok());
  REQUIRE(world.publish(world.small_bundle(world.first, "first_1")).ok());
  REQUIRE(world.publish(world.small_bundle(world.first, "first_2")).ok());
  auto site = SiteRuntime::open(world.site_config());
  REQUIRE(site.ok());
  (*site)->set_membership(world.membership);
  const auto synchronize = [&] {
    std::thread server([&] { (void)world.runtime->serve_once(world.now); });
    std::size_t accepted = 0;
    std::size_t rejected = 0;
    Status status = (*site)->connect("127.0.0.1", world.runtime->port());
    if (status.ok()) {
      status = (*site)->sync_once(Timestamp{platform::system_now_millis()}, &accepted, &rejected);
    } else {
      world.runtime->stop();
    }
    (*site)->disconnect("done");
    server.join();
    return status;
  };
  REQUIRE(synchronize().ok());
  CHECK_EQ((*site)->status().accepted_bundles, std::size_t{2});
  // The second publisher starts at generation 1 when the site has applied generation 2.
  REQUIRE(world.publish(world.small_bundle(world.second, "second_1")).ok());
  REQUIRE(synchronize().ok());
  CHECK_EQ((*site)->status().accepted_bundles, std::size_t{3});
  CHECK_EQ((*site)->status().applied_global_generation.value, std::uint64_t{2});
}

GPF_TEST(federation, a_sync_answers_with_what_the_site_lacks) {
  World world("delta");
  REQUIRE(world.open().ok());
  REQUIRE(world.admit(world.first).ok());
  REQUIRE(world.admit(world.second).ok());
  REQUIRE(world.publish(world.small_bundle(world.first, "a1")).ok());
  REQUIRE(world.publish(world.small_bundle(world.first, "a2")).ok());
  REQUIRE(world.publish(world.small_bundle(world.second, "b1")).ok());
  REQUIRE(world.publish(world.small_bundle(world.first, "a3")).ok());
  Peer peer(world);
  const auto offered = [&](std::uint64_t applied) {
    auto answer = peer.sync(applied);
    std::string out;
    if (!answer.ok()) return answer.error.to_string();
    for (const std::string& subject : subjects_of(answer->bundles)) out += subject + " ";
    if (!answer->complete) out += "incomplete";
    if (answer->grants.size() != 5) out += "without its grants";
    return out;
  };
  CHECK_EQ(offered(0), std::string("a1 a2 a3 b1 "));
  CHECK_EQ(offered(1), std::string("a2 a3 b1 "));
  CHECK_EQ(offered(2), std::string("a3 b1 "));
  CHECK_EQ(offered(3), std::string(""));
  // A generation this coordinator never assigned says nothing about what the site holds.
  CHECK_EQ(offered(9), std::string("a1 a2 a3 b1 "));
  CHECK(peer.finish().ok());
}

GPF_TEST(federation, an_answer_above_the_frame_bound_is_told_as_incomplete) {
  World world("large");
  REQUIRE(world.open().ok());
  REQUIRE(world.admit(world.first).ok());
  const std::string text(4000, 'x');
  for (int b = 0; b < 4; ++b) {
    std::vector<Rule> rules;
    for (int i = 0; i < 600; ++i) {
      rules.push_back(make_rule(world.ids, "power", "s" + std::to_string(b) + "_" + std::to_string(i),
                                text_value(text)));
    }
    REQUIRE(world.publish(world.bundle(world.first, std::move(rules))).ok());
  }
  {
    Peer peer(world);
    auto answer = peer.sync(0);
    if (!answer.ok()) NOTE(answer.error.to_string());
    CHECK(answer.ok());
    if (answer.ok()) {
      CHECK(!answer->complete);
      CHECK_EQ(answer->current_generation.value, std::uint64_t{4});
    }
    // The session goes on, and a site that lacks less gets all of it.
    auto rest = peer.sync(3);
    CHECK(rest.ok());
    if (rest.ok()) {
      CHECK(rest->complete);
      CHECK_EQ(rest->bundles.size(), std::size_t{1});
    }
    CHECK(peer.finish().ok());
  }
  {
    // A peer that disappears while it is being answered ends its session and nothing else.
    Peer vanishing(world);
    SyncRequestMessage request;
    request.applied_global_generation = Generation{2};
    REQUIRE(vanishing.socket.send_frame(encode_frame(make_envelope(MessageType::SyncRequest, SequenceNumber{2},
                                                                   sync_request_to_json(request)))).ok());
    vanishing.leave_in_the_middle_of_an_answer();
    const Status ended = vanishing.finish();
    if (!ended.ok()) NOTE(ended.error.to_string());
    CHECK(ended.ok());
  }
  CHECK_EQ(world.runtime->status().sessions, std::size_t{2});
}

// ---- Receipts --------------------------------------------------------------------------

GPF_TEST(federation, the_acknowledged_count_ends_at_the_first_receipt_not_recorded) {
  World world("prefix");
  REQUIRE(world.open().ok());
  const Receipt one = world.receipt("one");
  const Receipt two = world.receipt("two");
  Receipt foreign = world.receipt("foreign");
  foreign.id = ReceiptId{};
  foreign.federation = make_federation(world.ids);
  REQUIRE(seal_receipt(foreign).ok());
  Peer peer(world);
  auto first = peer.report({one, foreign, two});
  REQUIRE(first.ok());
  CHECK_EQ(first->request_id.value, std::uint64_t{1});
  CHECK_EQ(world.runtime->status().rejected_receipts, std::size_t{1});
  CHECK_EQ(world.runtime->status().collected_receipts, std::size_t{2});
  auto again = peer.report({one, two});
  REQUIRE(again.ok());
  CHECK_EQ(again->request_id.value, std::uint64_t{2});
  CHECK_EQ(world.runtime->collected_receipts().size(), std::size_t{2});
  CHECK(peer.finish().ok());
}

GPF_TEST(federation, a_receipt_under_the_identity_of_another_is_not_acknowledged) {
  World world("borrowed");
  REQUIRE(world.open().ok());
  const Receipt honest = world.receipt("the decision");
  Receipt contradiction = world.receipt("the opposite");
  contradiction.id = honest.id;
  REQUIRE(seal_receipt(contradiction).ok());
  Peer peer(world);
  auto first = peer.report({honest});
  REQUIRE(first.ok());
  CHECK_EQ(first->request_id.value, std::uint64_t{1});
  auto second = peer.report({contradiction});
  REQUIRE(second.ok());
  CHECK_EQ(second->request_id.value, std::uint64_t{0});
  const std::vector<Receipt> collected = world.runtime->collected_receipts();
  REQUIRE(collected.size() == 1);
  CHECK_EQ(collected[0].detail, std::string("the decision"));
  CHECK(peer.finish().ok());
}

GPF_TEST(federation, an_override_report_cannot_make_the_store_unreadable) {
  World world("override-report");
  REQUIRE(world.open().ok());
  REQUIRE(world.admit(world.first).ok());
  const PolicyBundle bundle = world.small_bundle(world.first, "max_kw");
  REQUIRE(world.publish(bundle).ok());
  OverrideReportMessage report;
  report.override_record =
      make_override(world.ids, world.config.federation, world.member, world.site, bundle.rules[0],
                    world.runtime->bundles()[0], Generation{1}, int_value(2), "operator", "local limit",
                    GrantId{}, world.now);
  report.outcome_code = std::string(200, 'c');
  {
    Peer peer(world);
    auto answer = peer.ask(MessageType::OverrideReport, 7, override_report_to_json(report));
    CHECK(answer.ok());
    if (answer.ok() && answer->type == MessageType::Ack) {
      auto ack = ack_from_json(answer->body);
      REQUIRE(ack.ok());
      CHECK(!ack->accepted);
    }
    report.outcome_code = "applied";
    for (int i = 0; i < 2; ++i) {
      auto kept = peer.ask(MessageType::OverrideReport, 8, override_report_to_json(report));
      CHECK(kept.ok());
      if (!kept.ok()) break;
      auto ack = ack_from_json(kept->body);
      REQUIRE(ack.ok());
      CHECK(ack->accepted);
    }
    CHECK(peer.finish().ok());
  }
  const Status reopened = world.open();
  if (!reopened.ok()) NOTE(reopened.error.to_string());
  REQUIRE(reopened.ok());
  CHECK_EQ(world.runtime->status().collected_receipts, std::size_t{1});
}

// ---- Sessions --------------------------------------------------------------------------

GPF_TEST(federation, a_refused_handshake_stays_refused) {
  World world("handshake");
  REQUIRE(world.open().ok());
  REQUIRE(world.admit(world.first).ok());
  REQUIRE(world.publish(world.small_bundle(world.first, "max_kw")).ok());
  Peer peer(world);
  HelloMessage stranger = world.hello();
  stranger.federation = make_federation(world.ids);
  CHECK(peer.is_answered_with(MessageType::ErrorReport, MessageType::Hello, 1, hello_to_json(stranger)));
  CHECK(!peer.sync(0).ok());
  CHECK(!peer.report({world.receipt("misdirected")}).ok());
  CHECK_EQ(world.runtime->status().collected_receipts, std::size_t{0});
  // The same connection may still introduce itself properly.
  CHECK(peer.is_answered_with(MessageType::Welcome, MessageType::Hello, 4, hello_to_json(world.hello())));
  auto answer = peer.sync(0);
  CHECK(answer.ok());
  if (answer.ok()) CHECK_EQ(answer->bundles.size(), std::size_t{1});
  CHECK(peer.finish().ok());
}

GPF_TEST(federation, a_malformed_request_is_refused_and_the_session_goes_on) {
  World world("malformed");
  REQUIRE(world.open().ok());
  Peer peer(world);
  CHECK(peer.is_answered_with(MessageType::ErrorReport, MessageType::SyncRequest, 1, JsonValue::object()));
  CHECK(peer.is_answered_with(MessageType::ErrorReport, MessageType::ReceiptReport, 2, JsonValue::object()));
  CHECK(peer.is_answered_with(MessageType::ErrorReport, MessageType::OverrideReport, 3, JsonValue::object()));
  CHECK(peer.sync(0).ok());
  const Status ended = peer.finish();
  CHECK(ended.ok());
  CHECK_EQ(world.runtime->status().sessions, std::size_t{1});
}

GPF_TEST(federation, a_stopped_coordinator_says_that_it_does_not_listen) {
  World world("stopped");
  REQUIRE(world.open().ok());
  CHECK(world.runtime->status().listening);
  world.runtime->stop();
  CHECK(!world.runtime->status().listening);
  CHECK(world.runtime->status().stopping);
  const Status served = world.runtime->serve_once(world.now);
  CHECK(!served.ok());
  CHECK_EQ(error_code_name(served.error.code), std::string("cancelled"));
  CHECK(world.runtime->shutdown().ok());
  CHECK(world.runtime->shutdown().ok());
}
