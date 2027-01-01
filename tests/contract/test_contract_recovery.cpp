// What a store makes of its files when it is opened: torn tails, damage, missing files and every
// step a compaction can be interrupted at.

#include "store_kit.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

using namespace gpf;
using namespace store_kit;
using gpf_test::TempDirectory;

GPF_TEST(recovery, a_torn_last_record_is_cut_off_wherever_it_ends) {
  TempDirectory directory("torn");
  const StoreOpenOptions options = options_for(directory.path(), 1);
  const Files files = written_store(options, 2);
  REQUIRE(!files.empty());
  const std::string log = files.at("wal-1.log");
  const std::vector<std::size_t> starts = record_starts(log);
  REQUIRE(starts.size() == 3);
  for (std::size_t end = starts[1] + 1; end < starts[2]; ++end) {
    for (const bool zeros : {false, true}) {
      // A crash leaves the file short, or as long as it was to be with zeros where data is missing.
      Files torn = files;
      torn["wal-1.log"] = log.substr(0, end) + std::string(zeros ? log.size() - end : 0, '\0');
      const std::size_t length = torn["wal-1.log"].size();
      put_files(options.directory, torn);
      {
        auto store = DurableStore::open(options);
        REQUIRE(store.ok());
        if (store->recovery().outcome != RecoveryOutcome::TornTailDiscarded) {
          NOTE("record cut after byte " + std::to_string(end - starts[1]) + (zeros ? ", zeros behind" : ""));
        }
        CHECK(store->recovery().outcome == RecoveryOutcome::TornTailDiscarded);
        CHECK_EQ(store->recovery().bytes_discarded, static_cast<std::uint64_t>(length - starts[1]));
        CHECK_EQ(store->records().size(), std::size_t{1});
        CHECK(put(*store, 2).ok());
      }
      CHECK(bytes_of(options.directory / "wal-1.log").size() == log.size());
    }
  }
  auto last = DurableStore::open(options);
  REQUIRE(last.ok());
  CHECK(last->recovery().outcome == RecoveryOutcome::Clean);
  CHECK_EQ(last->records().size(), std::size_t{2});
}

GPF_TEST(recovery, damage_with_one_valid_record_behind_it_is_never_cut_off) {
  TempDirectory directory("damage");
  const StoreOpenOptions options = options_for(directory.path(), 2);
  const Files files = written_store(options, 3);
  REQUIRE(!files.empty());
  const std::string log = files.at("wal-1.log");
  const std::vector<std::size_t> starts = record_starts(log);
  REQUIRE(starts.size() == 4);
  for (std::size_t record = 0; record < 2; ++record) {
    for (std::size_t at = starts[record]; at < starts[record + 1]; ++at) {
      const std::size_t field = at - starts[record];
      // Kind, flags, epoch and timestamp are not covered by the checksum of the format.
      if (field == 4 || field == 5 || (field >= 14 && field < 22) || (field >= 30 && field < kHeader)) continue;
      Files damaged = files;
      damaged["wal-1.log"][at] = static_cast<char>(damaged["wal-1.log"][at] ^ 0x41);
      put_files(options.directory, damaged);
      auto store = DurableStore::open(options);
      REQUIRE(store.ok());
      if (store->recovery().outcome != RecoveryOutcome::InteriorCorruption) {
        NOTE("record " + std::to_string(record + 1) + ", byte " + std::to_string(field));
      }
      CHECK(store->recovery().outcome == RecoveryOutcome::InteriorCorruption);
      CHECK(!store->is_writable());
      CHECK_EQ(store->records().size(), record);
      CHECK(!put(*store, 9).ok());
      CHECK(!store->compact("{}", kAt).ok());
      CHECK(bytes_of(options.directory / "wal-1.log") == damaged["wal-1.log"]);
    }
  }
}

GPF_TEST(recovery, committed_records_that_are_gone_are_not_a_clean_log) {
  TempDirectory directory("gone");
  const StoreOpenOptions options = options_for(directory.path(), 3);
  REQUIRE(!written_store(options, 3).empty());
  // The manifest this open publishes counts the three records.
  CHECK(DurableStore::open(options).ok());
  const Files files = files_of(options.directory);
  const std::string log = files.at("wal-1.log");
  const std::vector<std::size_t> starts = record_starts(log);
  REQUIRE(starts.size() == 4);
  for (const std::size_t keep : {std::size_t{0}, starts[1], starts[2], starts[2] + 20, log.size() - 1}) {
    Files shorter = files;
    shorter["wal-1.log"] = log.substr(0, keep);
    put_files(options.directory, shorter);
    for (int session = 0; session < 2; ++session) {
      auto store = DurableStore::open(options);
      REQUIRE(store.ok());
      if (store->is_writable()) NOTE("log cut to " + std::to_string(keep) + " bytes");
      CHECK(store->recovery().outcome == RecoveryOutcome::InteriorCorruption);
      CHECK(!store->is_writable());
      CHECK(!put(*store, 4).ok());
    }
    CHECK(bytes_of(options.directory / "wal-1.log") == shorter["wal-1.log"]);
  }
  put_files(options.directory, files);
  auto whole = DurableStore::open(options);
  REQUIRE(whole.ok());
  CHECK_EQ(whole->records().size(), std::size_t{3});
}

GPF_TEST(recovery, a_store_without_its_manifest_is_not_a_new_store) {
  TempDirectory directory("no-manifest");
  for (const bool compacted : {false, true}) {
    const StoreOpenOptions options = options_for(directory.child(compacted ? "snapshot" : "log"), 4);
    REQUIRE(!written_store(options, 2).empty());
    if (compacted) {
      auto store = DurableStore::open(options);
      REQUIRE(store.ok());
      REQUIRE(store->compact("{\"covered\":2}", kAt).ok());
    }
    const Files files = files_of(options.directory);
    REQUIRE(platform::remove_file_if_present(options.directory / "MANIFEST").ok());
    CHECK(!DurableStore::open(options).ok());
    CHECK(!DurableStore::open(options).ok());
    // Nothing was lost by trying: with its manifest the store is what it was.
    write_bytes(options.directory / "MANIFEST", files.at("MANIFEST"));
    auto store = DurableStore::open(options);
    REQUIRE(store.ok());
    CHECK_EQ(store->last_sequence().value, std::uint64_t{2});
    CHECK(put(*store, 3).ok());
    CHECK(DurableStore::open(options).ok());
  }
}

GPF_TEST(recovery, a_creation_interrupted_before_its_manifest_starts_again) {
  TempDirectory directory("half-created");
  const StoreOpenOptions options = options_for(directory.path(), 5);
  write_bytes(directory.path() / "wal-1.log", "");
  write_bytes(directory.path() / "MANIFEST.tmp", "{\"format_ver");
  {
    auto store = DurableStore::open(options);
    REQUIRE(store.ok());
    CHECK(store->recovery().outcome == RecoveryOutcome::CreatedNew);
    CHECK(put(*store, 1).ok());
  }
  auto reopened = DurableStore::open(options);
  REQUIRE(reopened.ok());
  CHECK_EQ(reopened->records().size(), std::size_t{1});
}

GPF_TEST(recovery, a_compaction_interrupted_at_any_step_leaves_one_snapshot_and_one_log) {
  TempDirectory directory("steps");
  const StoreOpenOptions options = options_for(directory.path(), 6);
  // Snapshot 2 and a log with the records 3 and 4, then the compaction to snapshot 4.
  REQUIRE(!written_store(options, 2).empty());
  {
    auto store = DurableStore::open(options);
    REQUIRE(store.ok());
    REQUIRE(store->compact("{\"covered\":2}", kAt).ok());
    REQUIRE(put(*store, 3).ok());
    REQUIRE(put(*store, 4).ok());
  }
  const Files before = files_of(options.directory);
  {
    auto store = DurableStore::open(options);
    REQUIRE(store.ok());
    REQUIRE(store->compact("{\"covered\":4}", kAt).ok());
  }
  const Files after = files_of(options.directory);
  REQUIRE(after.count("snapshot-4.gpf") == 1);
  REQUIRE(after.count("wal-5.log") == 1);

  std::vector<Files> steps;
  Files step = before;
  steps.push_back(step);
  step["snapshot-4.gpf.tmp"] = after.at("snapshot-4.gpf").substr(0, 20);
  steps.push_back(step);
  step.erase("snapshot-4.gpf.tmp");
  step["snapshot-4.gpf"] = after.at("snapshot-4.gpf");
  steps.push_back(step);
  step["wal-5.log"] = "";
  steps.push_back(step);
  step["MANIFEST.tmp"] = after.at("MANIFEST");
  steps.push_back(step);
  step.erase("MANIFEST.tmp");
  step["MANIFEST"] = after.at("MANIFEST");
  steps.push_back(step);
  step.erase("wal-3.log");
  steps.push_back(step);
  step.erase("snapshot-2.gpf");
  steps.push_back(step);

  for (std::size_t number = 0; number < steps.size(); ++number) {
    put_files(options.directory, steps[number]);
    const bool published = number >= 5;
    {
      auto store = DurableStore::open(options);
      REQUIRE(store.ok());
      NOTE("step " + std::to_string(number));
      CHECK(store->recovery().outcome == RecoveryOutcome::Clean);
      CHECK_EQ(store->last_sequence().value, std::uint64_t{4});
      CHECK_EQ(store->records().size(), published ? std::size_t{0} : std::size_t{2});
      CHECK_EQ(count_files(options.directory, "snapshot-"), std::size_t{1});
      CHECK_EQ(count_files(options.directory, "wal-"), std::size_t{1});
      CHECK_EQ(count_files(options.directory, "MANIFEST"), std::size_t{1});
      CHECK(put(*store, 5).ok());
      CHECK(store->compact("{\"covered\":5}", kAt).ok());
      CHECK(put(*store, 6).ok());
    }
    auto last = DurableStore::open(options);
    REQUIRE(last.ok());
    CHECK(last->recovery().outcome == RecoveryOutcome::Clean);
    CHECK_EQ(last->last_sequence().value, std::uint64_t{6});
    CHECK_EQ(last->records().size(), std::size_t{1});
  }
}

GPF_TEST(recovery, a_restored_manifest_does_not_bring_back_later_records) {
  TempDirectory directory("restored");
  const StoreOpenOptions options = options_for(directory.path(), 7);
  const Files backup = written_store(options, 2);
  REQUIRE(!backup.empty());
  {
    auto store = DurableStore::open(options);
    REQUIRE(store.ok());
    REQUIRE(put(*store, 3).ok());
    REQUIRE(store->compact("{\"covered\":3}", kAt).ok());
    REQUIRE(put(*store, 4).ok());
    REQUIRE(put(*store, 5).ok());
  }
  // The backup is copied over the directory, and the newer files stay beside it.
  for (const auto& file : backup) write_bytes(options.directory / file.first, file.second);
  {
    auto store = DurableStore::open(options);
    REQUIRE(store.ok());
    CHECK_EQ(store->last_sequence().value, std::uint64_t{2});
    REQUIRE(put(*store, 30).ok());
    REQUIRE(store->compact("{\"covered\":30}", kAt).ok());
    REQUIRE(put(*store, 40).ok());
  }
  auto last = DurableStore::open(options);
  REQUIRE(last.ok());
  CHECK(last->recovery().outcome == RecoveryOutcome::Clean);
  const std::vector<StoreRecord> records = last->records();
  REQUIRE(records.size() == 1);
  CHECK_EQ(records[0].payload, numbered(40));
}

GPF_TEST(recovery, the_state_in_the_snapshot_comes_back_with_the_records_after_it) {
  TempDirectory directory("state");
  gpf_test::SiteFixture fixture;
  StoreOpenOptions options = options_for(directory.path(), 8);
  options.identity.federation = fixture.federation;
  options.identity.member = fixture.member;
  options.identity.site = fixture.site;
  {
    auto store = DurableStore::open(options);
    REQUIRE(store.ok());
    const PolicyBundle bundle = fixture.global_bundle(
        {gpf_test::make_rule(fixture.ids, "power", "max_kw", gpf_test::int_value(100), RuleClass::Mandatory)},
        Generation{2});
    REQUIRE(store->append(StoreRecordKind::BundleAccepted, encode_bundle_record(bundle), kAt).ok());
    auto state = replay_records(store->identity(), store->records());
    REQUIRE(state.ok());
    REQUIRE(state->accepted_bundles.size() == 1);
    REQUIRE(store->compact(site_state_to_json(*state).dump(true), kAt).ok());
    REQUIRE(store->append(StoreRecordKind::GenerationFenced, encode_epoch_record(Epoch{6}), kAt).ok());
  }
  auto store = DurableStore::open(options);
  REQUIRE(store.ok());
  auto state = whole_state(*store);
  REQUIRE(state.ok());
  CHECK_EQ(state->accepted_bundles.size(), std::size_t{1});
  CHECK_EQ(state->applied_global_generation.value, std::uint64_t{2});
  CHECK_EQ(state->authority_epoch.value, std::uint64_t{6});
  CHECK_EQ(state->applied_sequence.value, std::uint64_t{2});
}

GPF_TEST(recovery, the_last_activation_says_when_contact_was_verified) {
  TempDirectory directory("contact");
  const StoreOpenOptions options = options_for(directory.path(), 11);
  const Timestamp ahead{1'900'000'000'000};
  const Timestamp corrected{1'700'000'000'000};
  {
    auto store = DurableStore::open(options);
    REQUIRE(store.ok());
    for (const Timestamp contact : {ahead, corrected, Timestamp{}}) {
      REQUIRE(store->append(StoreRecordKind::BundleActivated,
                            encode_generation_record(Generation{1}, Generation{1}, contact), kAt)
                  .ok());
    }
  }
  auto store = DurableStore::open(options);
  REQUIRE(store.ok());
  auto state = replay_records(store->identity(), store->records());
  REQUIRE(state.ok());
  CHECK_EQ(state->last_federation_contact.ms, corrected.ms);
}

#if defined(_WIN32)
GPF_TEST(recovery, a_failed_compaction_keeps_the_store_and_its_next_records) {
  TempDirectory directory("failed-compaction");
  const StoreOpenOptions options = options_for(directory.path(), 9);
  {
    auto store = DurableStore::open(options);
    REQUIRE(store.ok());
    REQUIRE(put(*store, 1).ok());
    {
      // Readable, but not replaceable.
      HANDLE held = CreateFileW((directory.path() / "MANIFEST").c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
      REQUIRE(held != INVALID_HANDLE_VALUE);
      CHECK(!store->compact("{\"covered\":1}", kAt).ok());
      CHECK(put(*store, 2).ok());
      CloseHandle(held);
    }
    CHECK_EQ(store->records().size(), std::size_t{2});
    CHECK(store->compact("{\"covered\":2}", kAt).ok());
    CHECK(put(*store, 3).ok());
  }
  auto last = DurableStore::open(options);
  REQUIRE(last.ok());
  CHECK(last->recovery().outcome == RecoveryOutcome::Clean);
  CHECK_EQ(last->last_sequence().value, std::uint64_t{3});
  CHECK_EQ(last->records().size(), std::size_t{1});
  CHECK_EQ(count_files(options.directory, "snapshot-"), std::size_t{1});
  CHECK_EQ(count_files(options.directory, "wal-"), std::size_t{1});
}

GPF_TEST(recovery, a_held_file_is_an_error_and_not_a_missing_store) {
  TempDirectory directory("held");
  const StoreOpenOptions options = options_for(directory.path(), 10);
  REQUIRE(!written_store(options, 2).empty());
  for (const char* name : {"MANIFEST", "wal-1.log"}) {
    HANDLE held = CreateFileW((directory.path() / name).c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    REQUIRE(held != INVALID_HANDLE_VALUE);
    auto refused = DurableStore::open(options);
    CHECK(!refused.ok());
    CHECK(refused.error.code != ErrorCode::NotFound);
    CloseHandle(held);
  }
  auto store = DurableStore::open(options);
  REQUIRE(store.ok());
  CHECK_EQ(store->records().size(), std::size_t{2});
}
#endif
