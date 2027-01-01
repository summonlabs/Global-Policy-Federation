// gpfctl as its usage text and the README describe it: options, files, exit codes, output.

#include "program_kit.hpp"

#include <filesystem>
#include <string>
#include <system_error>
#include <vector>

using namespace program_kit;

namespace {

const std::string kTool = GPF_CTL_PATH;

StoreOpenOptions store_options(const std::filesystem::path& directory, std::uint64_t seed = 5) {
  IdGenerator ids(seed);
  StoreOpenOptions options;
  options.directory = directory;
  options.identity.federation = make_federation(ids);
  options.identity.member = make_member(ids);
  options.identity.site = make_site(ids);
  options.identity.created_at = Timestamp{1};
  return options;
}

// A store with three records a replay accepts.
bool fill(DurableStore& store) {
  for (std::uint64_t i = 1; i <= 3; ++i) {
    if (!store.append(StoreRecordKind::BundleActivated, encode_generation_record(Generation{i}, Generation{}),
                      Timestamp{static_cast<Millis>(i)}).ok()) {
      return false;
    }
  }
  return true;
}

std::filesystem::path log_of(const std::filesystem::path& directory) { return directory / "wal-1.log"; }

}  // namespace

GPF_TEST(tool, a_wrong_option_is_refused_before_a_file_is_written) {
  TempDirectory directory("tool");
  const std::filesystem::path out = directory.child("plan.json");
  const std::vector<std::vector<std::string>> wrong = {
      {"--seed", "5x"},     {"--seed", "-1"},      {"--seed", ""},          {"--seed"},
      {"--seed", "abc"},    {"--seed=18446744073709551616"},                {"--sites", "2x"},
      {"--sites=0"},        {"--bundles", "1.5"},  {"--bundels", "3"},      {"--seed", "1", "--seed", "2"},
      {"stray"},            {"--sites", "65"}};
  for (const std::vector<std::string>& words : wrong) {
    std::vector<std::string> arguments{"scenario", "--out", text_of(out)};
    arguments.insert(arguments.end(), words.begin(), words.end());
    const Ended ended = run(directory, kTool, arguments);
    if (ended.code != 1) NOTE("accepted: " + joined(words));
    REQUIRE(ended.code == 1);
    CHECK(!ended.err.empty());
    REQUIRE(!std::filesystem::exists(out));
  }
}

GPF_TEST(tool, a_site_index_that_is_no_number_is_refused) {
  TempDirectory directory("tool");
  const std::filesystem::path plan = directory.child("plan.json");
  REQUIRE(save_plan(*generate_scenario(7, 2, 1), plan).ok());
  for (const std::string& index : std::vector<std::string>{"1x", "one", "-1", "", "2"}) {
    const std::filesystem::path out = directory.child("effective.json");
    const Ended ended = run(directory, kTool, {"compile", "--plan", text_of(plan), "--site-index=" + index, "--out", text_of(out)});
    if (ended.code != 1) NOTE("accepted: " + index);
    CHECK_EQ(ended.code, 1);
    CHECK(!ended.err.empty());
  }
  CHECK_EQ(run(directory, kTool, {"compile", "--plan", text_of(plan), "--partitioned=false"}).code, 1);
}

GPF_TEST(tool, the_documented_commands_work_in_their_order) {
  TempDirectory directory("tool");
  const std::string plan = text_of(directory.child("plan.json"));
  const std::string effective = text_of(directory.child("effective.json"));
  CHECK_EQ(run(directory, kTool, {"scenario", "--seed", "4242", "--sites", "2", "--bundles", "1", "--out", plan}).code, 0);
  CHECK_EQ(run(directory, kTool, {"validate-plan", plan}).code, 0);
  CHECK_EQ(run(directory, kTool, {"compile", "--plan=" + plan, "--site-index", "0", "--out=" + effective}).code, 0);
  const Ended explained = run(directory, kTool, {"explain", "--effective", effective, "--domain", "power", "--subject", "max_kw"});
  CHECK_EQ(explained.code, 0);
  auto entry = JsonValue::parse(explained.out);
  REQUIRE(entry.ok());
  CHECK_EQ(field(*entry, "state"), std::string("\"active\""));
  const Ended absent = run(directory, kTool, {"explain", "--effective", effective, "--domain", "power", "--subject", "nobody"});
  CHECK_EQ(absent.code, 0);
  auto nothing = JsonValue::parse(absent.out);
  REQUIRE(nothing.ok());
  CHECK_EQ(field(*nothing, "state"), std::string("\"absent\""));
}

GPF_TEST(tool, the_printed_seed_is_the_seed_that_was_used) {
  TempDirectory directory("tool");
  for (const std::string& seed : std::vector<std::string>{"9223372036854775807", "9223372036854775808"}) {
    const Ended ended = run(directory, kTool, {"scenario", "--seed", seed, "--out", text_of(directory.child("plan.json"))});
    if (ended.code == 1) continue;
    auto document = JsonValue::parse(ended.out);
    REQUIRE(document.ok());
    CHECK_EQ(field(*document, "seed"), seed);
  }
}

GPF_TEST(tool, verification_leaves_the_store_and_its_writer_alone) {
  TempDirectory directory("tool");
  const std::filesystem::path place = directory.child("store");
  auto store = DurableStore::open(store_options(place));
  REQUIRE(store.ok());
  REQUIRE(fill(*store));
  const auto before = contents_of(place);
  const Ended ended = run(directory, kTool, {"verify-store", text_of(place), "--json"});
  CHECK_EQ(ended.code, 0);
  auto report = JsonValue::parse(ended.out);
  REQUIRE(report.ok());
  CHECK_EQ(field(*report, "recovery"), std::string("\"clean\""));
  CHECK_EQ(number(*report, "records_replayed"), std::int64_t{3});
  CHECK_EQ(number(*report, "epoch"), static_cast<std::int64_t>(store->epoch().value));
  CHECK_EQ(field(*report, "writable"), std::string("true"));
  CHECK(contents_of(place) == before);
  // The running owner of the store was not fenced by somebody who only looked.
  CHECK(fill(*store));
}

GPF_TEST(tool, verification_keeps_a_torn_tail_to_be_examined) {
  TempDirectory directory("tool");
  const std::filesystem::path place = directory.child("store");
  {
    auto store = DurableStore::open(store_options(place));
    REQUIRE(store.ok());
    REQUIRE(fill(*store));
  }
  REQUIRE(platform::append_file_durable(log_of(place), "GPF1half a record").ok());
  const auto before = contents_of(place);
  for (int round = 0; round < 2; ++round) {
    const Ended ended = run(directory, kTool, {"verify-store", text_of(place)});
    CHECK_EQ(ended.code, 0);
    auto report = JsonValue::parse(ended.out);
    REQUIRE(report.ok());
    CHECK_EQ(field(*report, "recovery"), std::string("\"torn-tail-discarded\""));
    CHECK_EQ(number(*report, "bytes_discarded"), std::int64_t{17});
  }
  CHECK(contents_of(place) == before);
}

GPF_TEST(tool, interior_corruption_is_reported_with_exit_code_3) {
  TempDirectory directory("tool");
  const std::filesystem::path place = directory.child("store");
  {
    auto store = DurableStore::open(store_options(place));
    REQUIRE(store.ok());
    REQUIRE(fill(*store));
  }
  std::string log = content_of(log_of(place));
  log[60] = static_cast<char>(log[60] ^ 1);
  REQUIRE(platform::write_file_atomic(log_of(place), log).ok());
  const auto before = contents_of(place);
  const Ended ended = run(directory, kTool, {"verify-store", text_of(place)});
  CHECK_EQ(ended.code, 3);
  auto report = JsonValue::parse(ended.out);
  REQUIRE(report.ok());
  CHECK_EQ(field(*report, "recovery"), std::string("\"interior-corruption\""));
  CHECK_EQ(field(*report, "writable"), std::string("false"));
  CHECK(contents_of(place) == before);
}

GPF_TEST(tool, a_store_that_does_not_exist_is_not_created) {
  TempDirectory directory("tool");
  const std::filesystem::path place = directory.child("absent");
  const Ended ended = run(directory, kTool, {"verify-store", text_of(place)});
  CHECK_EQ(ended.code, 1);
  CHECK(!ended.err.empty());
  CHECK(!std::filesystem::exists(place));
}

GPF_TEST(tool, records_that_do_not_replay_are_a_failure) {
  TempDirectory directory("tool");
  const std::filesystem::path place = directory.child("store");
  {
    auto store = DurableStore::open(store_options(place));
    REQUIRE(store.ok());
    REQUIRE(store->append(StoreRecordKind::ReceiptAppended, "{\"receipt\":\"none\"}", Timestamp{1}).ok());
  }
  const Ended ended = run(directory, kTool, {"verify-store", text_of(place)});
  CHECK_EQ(ended.code, 1);
  CHECK(!ended.err.empty());
  auto report = JsonValue::parse(ended.out);
  REQUIRE(report.ok());
  CHECK(field(*report, "replay_error") != "missing");
}

GPF_TEST(tool, a_reason_is_never_cut_inside_a_letter) {
  TempDirectory directory("tool");
  const std::filesystem::path place = directory.child("store");
  auto plan = generate_scenario(11, 1, 1);
  REQUIRE(plan.ok());
  std::string reason = "x";
  for (int i = 0; i < 90; ++i) reason += "\xC3\xBC";
  {
    StoreOpenOptions options = store_options(place);
    options.identity.federation = plan->federation;
    options.identity.member = plan->sites[0].member;
    options.identity.site = plan->sites[0].site;
    auto store = DurableStore::open(options);
    REQUIRE(store.ok());
    IdGenerator ids(3);
    const LocalOverride record =
        make_override(ids, plan->federation, plan->sites[0].member, plan->sites[0].site, plan->bundles[0].rules[0],
                      plan->bundles[0], Generation{1}, int_value(95), "operator", reason);
    REQUIRE(store->append(StoreRecordKind::OverrideRegistered, encode_override_record(record), Timestamp{1}).ok());
  }
  const Ended ended = run(directory, kTool, {"verify-store", text_of(place)});
  CHECK_EQ(ended.code, 0);
  auto report = JsonValue::parse(ended.out);
  if (!report.ok()) NOTE(report.error.to_string());
  REQUIRE(report.ok());
  const JsonValue* held = report->find("held_overrides");
  REQUIRE(held != nullptr && held->array_items().size() == 1);
  const JsonValue* shown = held->array_items()[0].find("reason");
  REQUIRE(shown != nullptr);
  CHECK(shown->as_string().size() >= 94 && reason.rfind(shown->as_string(), 0) == 0);
}

GPF_TEST(tool, an_output_that_names_its_input_is_refused) {
  TempDirectory directory("tool");
  const std::filesystem::path plan = directory.child("plan.json");
  REQUIRE(save_plan(*generate_scenario(7, 2, 1), plan).ok());
  const std::string before = content_of(plan);
  CHECK_EQ(run(directory, kTool, {"compile", "--plan", text_of(plan), "--out", text_of(plan)}).code, 1);
  CHECK(content_of(plan) == before);
  const std::filesystem::path place = directory.child("store");
  {
    auto store = DurableStore::open(store_options(place));
    REQUIRE(store.ok());
    REQUIRE(fill(*store));
  }
  for (const char* name : {"MANIFEST", "wal-1.log"}) {
    const std::string held = content_of(place / name);
    CHECK_EQ(run(directory, kTool, {"verify-store", text_of(place), "--out", text_of(place / name)}).code, 1);
    CHECK(content_of(place / name) == held);
  }
}

GPF_TEST(tool, an_output_nobody_receives_is_a_failure) {
  TempDirectory directory("tool");
  const std::filesystem::path plan = directory.child("plan.json");
  REQUIRE(save_plan(*generate_scenario(7, 2, 1), plan).ok());
  CHECK_EQ(run(directory, kTool, {"version"}, Output::Refused).code, 1);
  CHECK_EQ(run(directory, kTool, {"validate-plan", text_of(plan)}, Output::Refused).code, 1);
  const Ended compiled = run(directory, kTool, {"compile", "--plan", text_of(plan)}, Output::Refused);
  CHECK_EQ(compiled.code, 1);
  CHECK(!compiled.err.empty());
  const std::filesystem::path nowhere = directory.child("missing") / "effective.json";
  const Ended unwritten = run(directory, kTool, {"compile", "--plan", text_of(plan), "--out", text_of(nowhere)});
  CHECK_EQ(unwritten.code, 1);
  CHECK(!unwritten.err.empty());
}

GPF_TEST(tool, names_in_any_script_are_files_like_others) {
  TempDirectory directory("tool");
  const std::filesystem::path place = directory.path() / path_of("pl\xC3\xA4ne \xD0\x96 \xE8\xA8\x88");
  std::error_code error;
  std::filesystem::create_directories(place, error);
  const std::filesystem::path plan = place / path_of("\xE8\xA8\x88.json");
  const Ended made = run(directory, kTool, {"scenario", "--seed", "3", "--out", text_of(plan)});
  CHECK_EQ(made.code, 0);
  CHECK(std::filesystem::exists(plan));
  auto document = JsonValue::parse(made.out);
  REQUIRE(document.ok());
  const JsonValue* named = document->find("out");
  REQUIRE(named != nullptr);
  CHECK_EQ(named->as_string(), text_of(plan));
  CHECK_EQ(run(directory, kTool, {"validate-plan", text_of(plan)}).code, 0);
}

GPF_TEST(tool, a_policy_explain_cannot_read_is_not_written) {
  TempDirectory directory("tool");
  const std::filesystem::path plan_path = directory.child("plan.json");
  auto plan = generate_scenario(21, 1, 1);
  REQUIRE(plan.ok());
  IdGenerator ids(99);
  for (std::size_t part = 0; part < 2; ++part) {
    PolicyBundle bundle = plan->bundles[part];
    std::vector<Rule> rules;
    for (std::size_t i = 0; i < 3000; ++i) {
      rules.push_back(make_rule(ids, "cooling", "zone_" + std::to_string(part) + "_" + std::to_string(i),
                                int_value(static_cast<std::int64_t>(i)), RuleClass::Default));
    }
    bundle.rules = std::move(rules);
    normalize_bundle(bundle);
    REQUIRE(seal_bundle(bundle).ok());
    plan->bundles[part] = bundle;
  }
  REQUIRE(save_plan(*plan, plan_path).ok());
  const std::filesystem::path out = directory.child("effective.json");
  const Ended compiled = run(directory, kTool, {"compile", "--plan", text_of(plan_path), "--out", text_of(out)});
  if (compiled.code == 0) {
    CHECK_EQ(run(directory, kTool, {"explain", "--effective", text_of(out), "--domain", "cooling", "--subject", "zone_0_1"}).code, 0);
  } else {
    CHECK_EQ(compiled.code, 1);
    CHECK(!compiled.err.empty());
    CHECK(!std::filesystem::exists(out));
  }
}
