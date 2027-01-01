// gpf_benchmarks: its option, its exit code, and that a line measures what its name says.

#include "program_kit.hpp"

#include <cstdlib>
#include <filesystem>
#include <set>
#include <string>
#include <system_error>

using namespace program_kit;

namespace {

[[maybe_unused]] std::set<std::string> benchmark_stores() {
  std::set<std::string> names;
  std::error_code error;
  for (const auto& entry : std::filesystem::directory_iterator(std::filesystem::temp_directory_path(), error)) {
    const std::string name = text_of(entry.path().filename());
    if (name.rfind("gpf-bench-store-", 0) == 0) names.insert(name);
  }
  return names;
}

}  // namespace

GPF_TEST(benchmark, a_scale_that_is_no_number_is_refused) {
  TempDirectory directory("benchmark");
  for (const char* word : {"--scale=abc", "--scale=0", "--scale=2x", "--scale=-1", "--scale=", "--scale",
                           "--scale=99999999999999999999", "--scal=1", "1"}) {
    const Ended ended = run(directory, GPF_BENCHMARK_PATH, {word});
    if (ended.code != 1) NOTE(std::string("accepted: ") + word);
    REQUIRE(ended.code == 1);
    CHECK(!ended.err.empty());
    CHECK(ended.out.empty());
  }
}

// Only where the benchmark is compiled for speed: without optimisation, or under a sanitizer, it runs
// for minutes and its numbers say nothing.
#if defined(NDEBUG) && !defined(__SANITIZE_ADDRESS__)
GPF_TEST(benchmark, every_line_measures_what_it_names) {
  TempDirectory directory("benchmark");
  const std::set<std::string> before = benchmark_stores();
  const Ended ended = run(directory, GPF_BENCHMARK_PATH, {"--scale=1"});
  CHECK_EQ(ended.code, 0);
  for (const char* name : {"bundle.seal", "bundle.verify", "effective.compile", "effective.compile_preverified",
                           "effective.compile_partitioned", "bundle.json.encode", "bundle.json.decode",
                           "protocol.encode", "protocol.decode", "protocol.roundtrip", "store.append", "store.replay",
                           "store.open_recovery", "complete"}) {
    if (ended.out.find("{\"benchmark\":\"" + std::string(name) + "\"") == std::string::npos) NOTE(name);
    CHECK(ended.out.find("{\"benchmark\":\"" + std::string(name) + "\"") != std::string::npos);
  }
  // A replay reads 201 records back into site state. Nothing parses a JSON document and hashes it in
  // a tenth of a microsecond, which is what a copy of the record list takes.
  const std::size_t line = ended.out.find("\"store.replay\"");
  REQUIRE(line != std::string::npos);
  const std::size_t mean = ended.out.find("\"mean_us\":", line);
  REQUIRE(mean != std::string::npos);
  CHECK(std::strtod(ended.out.c_str() + mean + 10, nullptr) > 20.1);
  for (const std::string& name : benchmark_stores()) CHECK(before.count(name) != 0);
}
#endif
