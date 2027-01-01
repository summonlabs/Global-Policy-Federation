// The store while it is open: what an append, a compaction or an opening promises, alone and next to
// another writer.

#include "store_kit.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

using namespace gpf;
using namespace store_kit;
using gpf_test::TempDirectory;

GPF_TEST(store, a_record_is_never_written_behind_half_of_another) {
  TempDirectory directory("half");
  const StoreOpenOptions options = options_for(directory.path(), 1);
  {
    auto store = DurableStore::open(options);
    REQUIRE(store.ok());
    REQUIRE(put(*store, 1).ok());
    const std::filesystem::path log = directory.path() / store->log_path();
    const std::uint64_t committed = *platform::file_size(log);
    {
      const NoRoomFrom full(log, committed + 8192);
      REQUIRE(full.active());
      const Status refused = store->append(StoreRecordKind::SiteDescriptor,
                                           "{\"text\":\"" + std::string(10'000, 'x') + "\"}", kAt);
      CHECK(!refused.ok());
    }
    CHECK_EQ(store->last_sequence().value, std::uint64_t{1});
    REQUIRE(put(*store, 2).ok());
    REQUIRE(put(*store, 3).ok());
  }
  for (int session = 0; session < 2; ++session) {
    auto reopened = DurableStore::open(options);
    REQUIRE(reopened.ok());
    CHECK_EQ(std::string(recovery_outcome_name(reopened->recovery().outcome)), std::string("clean"));
    const std::vector<StoreRecord> records = reopened->records();
    REQUIRE(records.size() == 3);
    CHECK_EQ(records[1].payload, numbered(2));
    CHECK_EQ(records[2].payload, numbered(3));
  }
}

GPF_TEST(store, a_compaction_after_a_failed_append_starts_an_empty_log) {
  TempDirectory directory("half-compact");
  const StoreOpenOptions options = options_for(directory.path(), 2);
  {
    auto store = DurableStore::open(options);
    REQUIRE(store.ok());
    REQUIRE(put(*store, 1).ok());
    REQUIRE(store->compact("{\"covered\":1}", kAt).ok());
    const std::filesystem::path log = directory.path() / store->log_path();
    {
      const NoRoomFrom full(log, 8192);
      REQUIRE(full.active());
      CHECK(!store->append(StoreRecordKind::SiteDescriptor,
                           "{\"text\":\"" + std::string(10'000, 'x') + "\"}", kAt)
                 .ok());
    }
    // The same sequence again, so the new log has the name of the one with the rest in it.
    REQUIRE(store->compact("{\"covered\":1}", kAt).ok());
    REQUIRE(put(*store, 2).ok());
  }
  auto reopened = DurableStore::open(options);
  REQUIRE(reopened.ok());
  CHECK(reopened->is_writable());
  CHECK_EQ(reopened->records().size(), std::size_t{1});
}

GPF_TEST(store, a_writer_that_lost_the_store_confirms_nothing_any_more) {
  TempDirectory directory("lost");
  for (int round = 0; round < 12; ++round) {
    const StoreOpenOptions options =
        options_for(directory.child("round-" + std::to_string(round)), 100 + static_cast<std::uint64_t>(round));
    auto first = DurableStore::open(options);
    REQUIRE(first.ok());
    std::atomic<int> confirmed{0};
    std::atomic<bool> stop{false};
    std::atomic<bool> ended{false};
    std::thread writer([&] {
      for (int number = 1; !stop.load(); ++number) {
        if (!put(*first, number).ok()) break;
        ++confirmed;
        std::this_thread::sleep_for(std::chrono::microseconds(100));
      }
      ended = true;
    });
    while (confirmed.load() < 2 && !ended.load()) std::this_thread::sleep_for(std::chrono::microseconds(200));
    auto second = DurableStore::open(options);
    const bool opened = second.ok();
    const bool appended = opened && put(*second, 0).ok();
    if (!opened) stop = true;
    writer.join();
    CHECK(opened);
    CHECK(appended);
    auto last = DurableStore::open(options);
    REQUIRE(last.ok());
    CHECK_EQ(std::string(recovery_outcome_name(last->recovery().outcome)), std::string("clean"));
    CHECK_EQ(last->records().size(), static_cast<std::size_t>(confirmed.load()) + 1);
  }
}

GPF_TEST(store, stores_opened_at_the_same_time_own_different_epochs) {
  TempDirectory directory("together");
  const StoreOpenOptions options = options_for(directory.path(), 3);
  REQUIRE(!written_store(options, 1).empty());
  std::size_t expected = 1;
  for (int round = 0; round < 8; ++round) {
    constexpr int kOpeners = 6;
    std::atomic<int> waiting{0};
    std::atomic<int> confirmed{0};
    std::mutex guard;
    std::set<std::uint64_t> epochs;
    std::vector<std::thread> openers;
    for (int opener = 0; opener < kOpeners; ++opener) {
      openers.emplace_back([&] {
        ++waiting;
        while (waiting.load() < kOpeners) std::this_thread::yield();
        auto store = DurableStore::open(options);
        if (!store.ok()) return;
        {
          const std::lock_guard<std::mutex> lock(guard);
          epochs.insert(store->epoch().value);
        }
        if (put(*store, 7).ok()) ++confirmed;
      });
    }
    for (std::thread& opener : openers) opener.join();
    CHECK_EQ(epochs.size(), static_cast<std::size_t>(kOpeners));
    CHECK(confirmed.load() >= 1);
    expected += static_cast<std::size_t>(confirmed.load());
    auto last = DurableStore::open(options);
    REQUIRE(last.ok());
    CHECK(last->is_writable());
    REQUIRE(last->records().size() == expected);
  }
}

GPF_TEST(store, a_record_replay_could_not_read_is_refused) {
  TempDirectory directory("unreadable");
  const StoreOpenOptions options = options_for(directory.path(), 4);
  std::string elements = "[0";
  for (std::size_t i = 0; i < limits::kMaxJsonElements; ++i) elements += ",0";
  elements += "]";
  {
    auto store = DurableStore::open(options);
    REQUIRE(store.ok());
    const Status many = store->append(StoreRecordKind::ReceiptAppended, elements, kAt);
    CHECK_EQ(std::string(error_code_name(many.error.code)), std::string("too-large"));
    CHECK(!store->append(StoreRecordKind::ReceiptAppended, "{\"text\":\"\xFF\"}", kAt).ok());
    CHECK_EQ(store->last_sequence().value, std::uint64_t{0});
    REQUIRE(store->append(StoreRecordKind::GenerationFenced, encode_epoch_record(Epoch{2}), kAt).ok());
  }
  auto reopened = DurableStore::open(options);
  REQUIRE(reopened.ok());
  CHECK(replay_records(reopened->identity(), reopened->records()).ok());
}

GPF_TEST(store, a_record_of_an_unknown_kind_is_neither_written_nor_skipped) {
  TempDirectory directory("kind");
  const StoreOpenOptions options = options_for(directory.path(), 5);
  {
    auto store = DurableStore::open(options);
    REQUIRE(store.ok());
    CHECK(!store->append(static_cast<StoreRecordKind>(77), "{}", kAt).ok());
    CHECK_EQ(store->last_sequence().value, std::uint64_t{0});
    REQUIRE(store->append(StoreRecordKind::GenerationFenced, encode_epoch_record(Epoch{2}), kAt).ok());
  }
  // The checksum covers the payload, not the kind: a damaged kind is found here or nowhere.
  const std::filesystem::path log = directory.path() / "wal-1.log";
  std::string bytes = bytes_of(log);
  bytes[4] = static_cast<char>(77);
  write_bytes(log, bytes);
  auto reopened = DurableStore::open(options);
  REQUIRE(reopened.ok());
  CHECK(!replay_records(reopened->identity(), reopened->records()).ok());
}

GPF_TEST(store, a_snapshot_that_cannot_be_read_back_does_not_replace_the_log) {
  TempDirectory directory("snapshot-text");
  const StoreOpenOptions options = options_for(directory.path(), 6);
  {
    auto store = DurableStore::open(options);
    REQUIRE(store.ok());
    REQUIRE(put(*store, 1).ok());
    CHECK(!store->compact("{\"text\":\"\xC3\x28\"}", kAt).ok());
    REQUIRE(put(*store, 2).ok());
  }
  auto reopened = DurableStore::open(options);
  REQUIRE(reopened.ok());
  CHECK_EQ(reopened->records().size(), std::size_t{2});
}

GPF_TEST(store, a_writer_does_not_write_into_another_store) {
  TempDirectory directory("replaced");
  const StoreOpenOptions options = options_for(directory.child("one"), 7);
  const Files other = written_store(options_for(directory.child("two"), 8), 1);
  REQUIRE(!other.empty());
  auto store = DurableStore::open(options);
  REQUIRE(store.ok());
  REQUIRE(put(*store, 1).ok());
  for (const auto& file : other) write_bytes(options.directory / file.first, file.second);
  const Status refused = put(*store, 2);
  CHECK_EQ(std::string(error_code_name(refused.error.code)), std::string("fenced"));
  CHECK(bytes_of(options.directory / "wal-1.log") == other.at("wal-1.log"));
}

GPF_TEST(store, a_record_is_not_confirmed_into_a_log_nobody_reads) {
  TempDirectory directory("other-log");
  const StoreOpenOptions options = options_for(directory.path(), 9);
  auto store = DurableStore::open(options);
  REQUIRE(store.ok());
  const std::filesystem::path manifest = directory.path() / "MANIFEST";
  write_bytes(directory.path() / "wal-9.log", "");
  write_bytes(manifest, edited_manifest(bytes_of(manifest), {{"wal", JsonValue::text("wal-9.log")}}));
  CHECK(!put(*store, 1).ok());
}

GPF_TEST(store, a_log_that_is_gone_takes_no_record) {
  TempDirectory directory("gone-log");
  const StoreOpenOptions options = options_for(directory.path(), 10);
  auto store = DurableStore::open(options);
  REQUIRE(store.ok());
  REQUIRE(put(*store, 1).ok());
  const std::filesystem::path log = directory.path() / "wal-1.log";
  const std::string bytes = bytes_of(log);
  REQUIRE(platform::remove_file_if_present(log).ok());
  CHECK(!put(*store, 2).ok());
  write_bytes(log, bytes);
  REQUIRE(put(*store, 2).ok());
  auto reopened = DurableStore::open(options);
  REQUIRE(reopened.ok());
  CHECK_EQ(reopened->records().size(), std::size_t{2});
}

GPF_TEST(store, the_last_numbers_leave_a_store_that_still_opens) {
  TempDirectory directory("last-numbers");
  const JsonValue last = JsonValue::integer(INT64_MAX);
  // The epoch: refused, and nothing changed.
  {
    const StoreOpenOptions options = options_for(directory.child("epoch"), 11);
    Files files = written_store(options, 1);
    REQUIRE(!files.empty());
    files["MANIFEST"] = edited_manifest(files["MANIFEST"], {{"epoch", last}});
    put_files(options.directory, files);
    auto refused = DurableStore::open(options);
    CHECK(!refused.ok());
    CHECK_EQ(std::string(error_code_name(refused.error.code)), std::string("overflow"));
    CHECK(bytes_of(options.directory / "MANIFEST") == files["MANIFEST"]);
  }
  // The reopen count: it stays at its last value.
  {
    const StoreOpenOptions options = options_for(directory.child("count"), 12);
    Files files = written_store(options, 1);
    REQUIRE(!files.empty());
    files["MANIFEST"] = edited_manifest(files["MANIFEST"], {{"reopen_count", last}});
    put_files(options.directory, files);
    CHECK(DurableStore::open(options).ok());
    CHECK(DurableStore::open(options).ok());
  }
  // The sequence: the append after the last one is refused, and the store opens again.
  {
    const StoreOpenOptions options = options_for(directory.child("sequence"), 13);
    Files files = written_store(options, 0);
    REQUIRE(!files.empty());
    files["MANIFEST"] =
        edited_manifest(files["MANIFEST"], {{"sequence", last}, {"snapshot_sequence", last}});
    put_files(options.directory, files);
    {
      auto store = DurableStore::open(options);
      REQUIRE(store.ok());
      CHECK(!put(*store, 1).ok());
    }
    CHECK(DurableStore::open(options).ok());
    CHECK(DurableStore::open(options).ok());
  }
}

GPF_TEST(store, a_receipt_with_the_last_number_survives_a_snapshot) {
  gpf_test::SiteFixture fixture;
  Receipt receipt;
  receipt.federation = fixture.federation;
  receipt.member = fixture.member;
  receipt.site = fixture.site;
  receipt.bundle.value = fixture.ids.next();
  receipt.kind = ReceiptKind::Accepted;
  receipt.reason_code = "accepted";
  receipt.at = fixture.now;
  receipt.sequence = SequenceNumber{static_cast<std::uint64_t>(INT64_MAX)};
  REQUIRE(seal_receipt(receipt).ok());
  PersistedSiteState state;
  state.identity.id.value = fixture.ids.next();
  state.identity.federation = fixture.federation;
  state.identity.member = fixture.member;
  state.identity.site = fixture.site;
  StoreRecord record;
  record.kind = StoreRecordKind::ReceiptAppended;
  record.sequence = SequenceNumber{1};
  record.payload = encode_receipt_record(receipt);
  bool applied = false;
  REQUIRE(apply_record(state, record, applied).ok());
  CHECK(applied);
  auto restored = site_state_from_json(site_state_to_json(state));
  CHECK(restored.ok());
}

GPF_TEST(store, stores_created_in_the_same_moment_have_different_identities) {
  TempDirectory directory("identities");
  constexpr int kStores = 8;
  for (int round = 0; round < 12; ++round) {
    std::atomic<int> waiting{0};
    std::mutex guard;
    std::set<std::string> identities;
    std::vector<std::thread> creators;
    for (int number = 0; number < kStores; ++number) {
      creators.emplace_back([&, number] {
        StoreOpenOptions options = options_for(
            directory.child(std::to_string(round) + "-" + std::to_string(number)), 14);
        options.identity.id = StoreId{};
        ++waiting;
        while (waiting.load() < kStores) std::this_thread::yield();
        auto store = DurableStore::open(options);
        if (!store.ok()) return;
        const std::lock_guard<std::mutex> lock(guard);
        identities.insert(store->identity().id.to_string());
      });
    }
    for (std::thread& creator : creators) creator.join();
    CHECK_EQ(identities.size(), static_cast<std::size_t>(kStores));
  }
}

GPF_TEST(store, a_refused_open_makes_no_directory) {
  TempDirectory directory("refused");
  StoreOpenOptions absent = options_for(directory.child("absent"), 15);
  absent.create_if_missing = false;
  auto missing = DurableStore::open(absent);
  CHECK_EQ(std::string(error_code_name(missing.error.code)), std::string("not-found"));
  CHECK(!std::filesystem::exists(absent.directory));

  StoreOpenOptions ownerless;
  ownerless.directory = directory.child("ownerless");
  auto refused = DurableStore::open(ownerless);
  CHECK_EQ(std::string(error_code_name(refused.error.code)), std::string("invalid-argument"));
  CHECK(!std::filesystem::exists(ownerless.directory));

  // A directory that is no store stays as it was.
  std::filesystem::create_directories(absent.directory);
  CHECK(!DurableStore::open(absent).ok());
  CHECK(std::filesystem::is_empty(absent.directory));
}

GPF_TEST(store, an_inspection_changes_nothing) {
  TempDirectory directory("inspect");
  const StoreOpenOptions options = options_for(directory.path(), 16);
  StoreOpenOptions inspect = options;
  inspect_only(inspect);
  {
    auto writer = DurableStore::open(options);
    REQUIRE(writer.ok());
    REQUIRE(put(*writer, 1).ok());
    {
      auto seen = DurableStore::open(inspect);
      REQUIRE(seen.ok());
      CHECK(!seen->is_writable());
      CHECK(seen->recovery().writable);
      CHECK_EQ(seen->epoch().value, writer->epoch().value);
      CHECK_EQ(seen->records().size(), std::size_t{1});
      CHECK(!put(*seen, 2).ok());
      CHECK(!seen->compact("{}", kAt).ok());
    }
    // The site that was looked at still owns its store.
    REQUIRE(put(*writer, 2).ok());
  }
  REQUIRE(platform::append_file_durable(directory.path() / "wal-1.log", "GPF1 half a record").ok());
  const Files before = files_of(directory.path());
  {
    auto seen = DurableStore::open(inspect);
    REQUIRE(seen.ok());
    CHECK(seen->recovery().outcome == RecoveryOutcome::TornTailDiscarded);
    CHECK_EQ(seen->recovery().bytes_discarded, std::uint64_t{18});
    CHECK_EQ(seen->recovery().last_sequence.value, std::uint64_t{2});
  }
  CHECK(files_of(directory.path()) == before);
  // Nothing is created for an inspection either.
  StoreOpenOptions absent = options_for(directory.child("absent"), 17);
  inspect_only(absent);
  CHECK(!DurableStore::open(absent).ok());
  CHECK(!std::filesystem::exists(absent.directory));
}
