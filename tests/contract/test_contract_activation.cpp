// Activation: what is compiled is what is committed, and everything it found is durable and told.

#include "site_kit.hpp"
#include "test_support.hpp"

#include <atomic>
#include <chrono>
#include <fstream>
#include <ios>
#include <string>
#include <thread>
#include <vector>

using namespace gpf;
using namespace gpf_test;
using namespace gpf_site_kit;

namespace {

// Advisory rules keep the compiler busy and leave no receipts.
std::vector<Rule> busy_rules(World& world, std::size_t count) {
  std::vector<Rule> rules;
  rules.push_back(make_rule(world.ids, "power", "max_kw", int_value(120), RuleClass::Mandatory));
  for (std::size_t i = 0; i < count; ++i) {
    rules.push_back(make_rule(world.ids, "network", "hint_" + std::to_string(i),
                              int_value(static_cast<std::int64_t>(i)), RuleClass::Advisory));
  }
  return rules;
}

}  // namespace

// Race: overrides are registered under the current local generation while policy is activated. The
// log tells the order, so every activation can be held against what was registered before it.
GPF_TEST(activation, an_activation_contains_every_override_that_is_in_the_log_before_it) {
  World world("activation-race");
  const PolicyBundle bundle = world.bundle(busy_rules(world, 1500));
  std::vector<std::size_t> seen;
  std::size_t stale = 0;
  {
    auto site = world.open();
    REQUIRE(site.ok());
    REQUIRE((*site)->ingest_sync(world.sync({bundle}), wall_clock(), nullptr, nullptr).ok());
    const Rule& rule = bundle.rules[0].domain == "power" ? bundle.rules[0] : bundle.rules.back();
    std::atomic<bool> done{false};
    std::atomic<int> refused{0};
    std::thread author([&] {
      for (int i = 0; i < 25; ++i) {
        const LocalOverride record =
            make_override(world.ids, world.federation, world.member, world.site, rule, bundle, Generation{1},
                          int_value(i), "operator", "race", GrantId{}, wall_clock());
        bool accepted = false;
        if (!(*site)->register_override(record, &accepted, nullptr).ok() || !accepted) ++refused;
        std::this_thread::sleep_for(std::chrono::milliseconds(6));
      }
      done = true;
    });
    bool last = false;
    while (true) {
      const bool finished = done.load();
      auto compiled = (*site)->activate(wall_clock(), nullptr);
      if (compiled.ok()) {
        seen.push_back(compiled->overrides_applied + compiled->overrides_refused);
        last = finished;
      } else if (compiled.error.code == ErrorCode::StaleGeneration) {
        ++stale;
      } else {
        NOTE("activation failed: " + compiled.error.to_string());
        break;
      }
      if (finished) break;
    }
    author.join();
    CHECK(last);
    CHECK_EQ(refused.load(), 0);
    CHECK_EQ((*site)->status().stale_compilations, stale);
    REQUIRE((*site)->shutdown().ok());
  }
  StoreOpenOptions options;
  options.directory = world.store();
  auto store = DurableStore::open(options);
  REQUIRE(store.ok());
  std::size_t registered = 0;
  std::size_t activation = 0;
  std::size_t incomplete = 0;
  for (const StoreRecord& record : store->records()) {
    if (record.kind == StoreRecordKind::OverrideRegistered) ++registered;
    if (record.kind != StoreRecordKind::BundleActivated) continue;
    REQUIRE(activation < seen.size());
    if (seen[activation] != registered) ++incomplete;
    ++activation;
  }
  CHECK_EQ(activation, seen.size());
  CHECK_EQ(incomplete, std::size_t{0});
}

GPF_TEST(activation, a_conflict_is_recorded_once_and_survives_a_restart) {
  World world("activation-conflict");
  std::size_t told = 0;
  {
    auto site = world.open();
    REQUIRE(site.ok());
    (*site)->set_listener([&](const SiteEvent& event) {
      if (event.kind == SiteEventKind::ConflictRecorded) ++told;
    });
    REQUIRE((*site)
                ->ingest_sync(world.sync({world.limit(120), world.limit(90, Generation{1}, world.other_publisher)}),
                              wall_clock(), nullptr, nullptr)
                .ok());
    for (int round = 0; round < 2; ++round) {
      auto compiled = (*site)->activate(wall_clock(), nullptr);
      REQUIRE(compiled.ok());
      CHECK_EQ(compiled->conflicts.size(), std::size_t{1});
      CHECK_EQ((*site)->status().conflicts, std::size_t{1});
    }
    CHECK_EQ(told, std::size_t{1});
    (*site)->set_listener({});
  }
  auto site = world.open();
  REQUIRE(site.ok());
  CHECK_EQ((*site)->status().conflicts, std::size_t{1});
  REQUIRE((*site)->state().conflicts.size() == 1);
  CHECK_EQ((*site)->state().conflicts[0].subject, std::string("max_kw"));
}

GPF_TEST(activation, an_applied_policy_is_told_after_it_is_durable) {
  World world("activation-event");
  auto site = world.open();
  REQUIRE(site.ok());
  REQUIRE((*site)->ingest_sync(world.sync({world.limit(120)}), wall_clock(), nullptr, nullptr).ok());
  std::size_t told = 0;
  std::size_t receipts = 0;
  (*site)->set_listener([&](const SiteEvent& event) {
    if (event.kind != SiteEventKind::PolicyApplied) return;
    ++told;
    receipts = (*site)->state().receipts.size();
  });
  std::size_t recorded = 0;
  REQUIRE((*site)->activate(wall_clock(), &recorded).ok());
  (*site)->set_listener({});
  CHECK_EQ(told, std::size_t{1});
  CHECK(recorded > 0);
  CHECK_EQ(receipts, recorded + 1);
}

GPF_TEST(activation, nothing_is_queued_after_a_shutdown) {
  World world("activation-queue");
  SiteConfig config = world.config();
  config.worker_threads = 1;
  auto site = SiteRuntime::open(config);
  REQUIRE(site.ok());
  (*site)->set_membership(world.membership);
  REQUIRE((*site)->ingest_sync(world.sync({world.bundle(busy_rules(world, 3000))}), wall_clock(), nullptr,
                               nullptr)
              .ok());
  std::vector<std::thread> callers;
  for (int i = 0; i < 6; ++i) {
    callers.emplace_back([&] { (void)(*site)->compile_effective_policy(wall_clock()); });
  }
  while ((*site)->status().queued_tasks < 4) std::this_thread::sleep_for(std::chrono::microseconds(100));
  CHECK((*site)->shutdown().ok());
  for (std::thread& caller : callers) caller.join();
  CHECK_EQ((*site)->status().queued_tasks, std::size_t{0});
}

// Control: the time of the last verified contact is part of every activation.
GPF_TEST(activation, a_restart_does_not_reset_the_clock_staleness_is_measured_from) {
  World world("activation-contact");
  {
    auto site = world.open();
    REQUIRE(site.ok());
    REQUIRE((*site)->ingest_sync(world.sync({world.limit(120)}), ago(3 * kDay), nullptr, nullptr).ok());
    REQUIRE((*site)->activate(ago(3 * kDay), nullptr).ok());
  }
  auto site = world.open();
  REQUIRE(site.ok());
  auto compiled = (*site)->compile_effective_policy(wall_clock());
  REQUIRE(compiled.ok());
  REQUIRE(compiled->find("power", "max_kw") != nullptr);
  CHECK(compiled->find("power", "max_kw")->state == EntryState::Withheld);
}

// Control: a store with interior damage is read, never written.
GPF_TEST(activation, a_damaged_store_still_answers_and_takes_nothing) {
  World world("activation-damaged");
  std::streamoff record_bytes = 0;
  {
    auto site = world.open();
    REQUIRE(site.ok());
    REQUIRE((*site)->ingest_sync(world.sync({world.limit(120)}), wall_clock(), nullptr, nullptr).ok());
    for (int i = 0; i < 3; ++i) REQUIRE((*site)->record_receipt(world.receipt(std::to_string(i))).ok());
    record_bytes = static_cast<std::streamoff>(encode_receipt_record((*site)->state().receipts.back()).size()) + 38;
  }
  {
    std::fstream log(world.store() / "wal-1.log", std::ios::binary | std::ios::in | std::ios::out);
    log.seekp(-(record_bytes + record_bytes / 2), std::ios::end);  // inside the last but one
    log.write("XXXX", 4);
  }
  auto site = world.open();
  REQUIRE(site.ok());
  CHECK_EQ((*site)->status().accepted_bundles, std::size_t{1});
  CHECK((*site)->compile_effective_policy(wall_clock()).ok());
  const SequenceNumber before = (*site)->state().applied_sequence;
  auto refused = (*site)->activate(wall_clock(), nullptr);
  CHECK(!refused.ok());
  CHECK(refused.error.code == ErrorCode::InteriorCorruption);
  CHECK(!(*site)->ingest_sync(world.sync({world.limit(90, Generation{2})}), wall_clock(), nullptr, nullptr).ok());
  CHECK_EQ((*site)->state().applied_sequence.value, before.value);
}
