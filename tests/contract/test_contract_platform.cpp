// The promises of gpf/platform.hpp: what a file operation reports, what a reader sees while a file is
// replaced, and how a child process is started and waited for.

#include "fixtures.hpp"
#include "gpf/platform.hpp"
#include "test_support.hpp"

#include <atomic>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#if defined(_WIN32)
#if !defined(NOMINMAX)
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <sys/stat.h>
#endif

using namespace gpf;
using gpf_test::TempDirectory;
namespace fs = std::filesystem;

namespace {

void put(const fs::path& path, const std::string& text) {
  std::ofstream stream(path, std::ios::binary | std::ios::trunc);
  stream << text;
}

std::string get(const fs::path& path) {
  auto text = platform::read_file(path);
  return text.ok() ? *text : std::string("<") + error_code_name(text.error.code) + ">";
}

// "Zuerich" with its real second letter, and two letters no European code page has.
fs::path foreign_name() { return fs::path(std::u8string(u8"Z\u00FCrich-\u6771\u4EAC")); }

#if defined(_WIN32)
// Keeps a file open without sharing anything: nobody may look into it meanwhile.
class Held {
 public:
  explicit Held(const fs::path& path)
      : handle_(CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                            FILE_ATTRIBUTE_NORMAL, nullptr)) {}
  ~Held() { release(); }
  Held(const Held&) = delete;
  Held& operator=(const Held&) = delete;
  bool ok() const { return handle_ != INVALID_HANDLE_VALUE; }
  void release() {
    if (handle_ != INVALID_HANDLE_VALUE) CloseHandle(handle_);
    handle_ = INVALID_HANDLE_VALUE;
  }

 private:
  HANDLE handle_;
};
#endif

}  // namespace

GPF_TEST(platform, a_missing_file_and_a_missing_folder_are_not_found) {
  TempDirectory directory("platform-missing");
  const fs::path file = directory.child("nothing.txt");
  const fs::path below = directory.child("no-folder") / "nothing.txt";
  CHECK_EQ(platform::read_file(file).error.code, ErrorCode::NotFound);
  CHECK_EQ(platform::read_file(below).error.code, ErrorCode::NotFound);
  CHECK_EQ(platform::file_size(file).error.code, ErrorCode::NotFound);
  CHECK_EQ(platform::file_size(below).error.code, ErrorCode::NotFound);
  CHECK(!platform::path_exists(file));
  CHECK(!platform::path_exists(below));
  CHECK(platform::remove_file_if_present(file).ok());
  CHECK(platform::remove_file_if_present(below).ok());
}

GPF_TEST(platform, the_read_limit_counts_what_the_file_holds) {
  TempDirectory directory("platform-limit");
  const fs::path file = directory.child("data.bin");
  put(file, std::string(40000, 'x'));
  CHECK_EQ(platform::read_file(file, 39999).error.code, ErrorCode::TooLarge);
  auto whole = platform::read_file(file, 40000);
  REQUIRE(whole.ok());
  CHECK_EQ(whole->size(), std::size_t{40000});
  put(file, "");
  CHECK_EQ(get(file), std::string());
}

GPF_TEST(platform, a_bare_file_name_is_written_into_the_current_directory) {
  TempDirectory directory("platform-bare");
  const fs::path before = fs::current_path();
  fs::current_path(directory.path());
  const Status written = platform::write_file_atomic("plan.json", "{}");
  fs::current_path(before);
  CHECK(written.ok());
  CHECK_EQ(get(directory.child("plan.json")), std::string("{}"));
}

GPF_TEST(platform, a_reader_sees_the_old_or_the_new_content) {
  TempDirectory directory("platform-replace");
  const fs::path file = directory.child("manifest");
  const std::string shorter(3000, 'a');
  const std::string longer(60000, 'b');
  REQUIRE(platform::write_file_atomic(file, shorter).ok());
  std::atomic<bool> stop{false};
  std::atomic<int> torn{0};
  std::atomic<int> refused{0};
  std::vector<std::thread> readers;
  for (int i = 0; i < 2; ++i) {
    readers.emplace_back([&] {
      while (!stop.load()) {
        auto text = platform::read_file(file);
        if (!text.ok()) {
          ++refused;
        } else if (*text != shorter && *text != longer) {
          ++torn;
        }
      }
    });
  }
  int failed = 0;
  for (int i = 0; i < 250; ++i) {
    if (!platform::write_file_atomic(file, i % 2 == 0 ? longer : shorter).ok()) ++failed;
  }
  stop.store(true);
  for (std::thread& reader : readers) reader.join();
  CHECK_EQ(failed, 0);
  CHECK_EQ(torn.load(), 0);
  CHECK_EQ(refused.load(), 0);
}

GPF_TEST(platform, two_writers_of_one_file_do_not_share_a_temporary_file) {
  TempDirectory directory("platform-writers");
  const fs::path file = directory.child("manifest");
  std::atomic<int> failed{0};
  std::atomic<int> mixed{0};
  std::vector<std::thread> writers;
  for (int w = 0; w < 4; ++w) {
    writers.emplace_back([&, w] {
      const std::string mine(static_cast<std::size_t>(2000 + 9000 * w), static_cast<char>('a' + w));
      for (int i = 0; i < 60; ++i) {
        if (!platform::write_file_atomic(file, mine).ok()) ++failed;
        auto text = platform::read_file(file);
        if (!text.ok() || text->empty() || text->find_first_not_of(text->front()) != std::string::npos ||
            text->size() != static_cast<std::size_t>(2000 + 9000 * (text->front() - 'a'))) {
          ++mixed;
        }
      }
    });
  }
  for (std::thread& writer : writers) writer.join();
  CHECK_EQ(failed.load(), 0);
  CHECK_EQ(mixed.load(), 0);
  auto names = platform::list_regular_files(directory.path());
  REQUIRE(names.ok());
  CHECK_EQ(names->size(), std::size_t{1});
}

GPF_TEST(platform, an_append_succeeds_while_another_program_reads_the_file) {
  TempDirectory directory("platform-append");
  const fs::path file = directory.child("wal.log");
  REQUIRE(platform::append_file_durable(file, "one").ok());
  std::ifstream inspection(file, std::ios::binary);
  REQUIRE(inspection.good());
  CHECK(platform::append_file_durable(file, "two").ok());
  CHECK_EQ(get(file), std::string("onetwo"));
}

GPF_TEST(platform, a_link_to_a_file_is_not_listed) {
  TempDirectory directory("platform-links");
  put(directory.child("outside.txt"), "x");
  const fs::path folder = directory.child("store");
  fs::create_directories(folder / "sub");
  put(folder / "b.log", "b");
  put(folder / "a.log", "a");
  std::error_code error;
  fs::create_symlink(directory.child("outside.txt"), folder / "link.log", error);
  if (error) NOTE("this account may not create symbolic links");
  auto names = platform::list_regular_files(folder);
  REQUIRE(names.ok());
  CHECK_EQ(names->size(), std::size_t{2});
  CHECK_EQ(names->front(), std::string("a.log"));
  CHECK_EQ(platform::list_regular_files(directory.child("none")).error.code, ErrorCode::IoError);
}

GPF_TEST(platform, a_name_that_begins_with_two_dots_is_inside) {
  TempDirectory directory("platform-dots");
  CHECK(platform::is_within_directory(directory.path(), directory.child("..data")));
  CHECK(platform::is_within_directory(directory.path(), directory.path()));
  CHECK(!platform::is_within_directory(directory.path(), directory.path() / ".." / "other"));
  CHECK(!platform::is_within_directory(directory.path(), directory.path().parent_path()));
}

GPF_TEST(platform, paths_keep_letters_of_every_script) {
  TempDirectory directory("platform-letters");
  const fs::path folder = directory.path() / foreign_name();
  REQUIRE(platform::ensure_directory(folder).ok());
  const fs::path file = folder / foreign_name();
  REQUIRE(platform::write_file_atomic(file, "one").ok());
  REQUIRE(platform::append_file_durable(file, "two").ok());
  CHECK_EQ(get(file), std::string("onetwo"));
  CHECK(platform::truncate_file(file, 3).ok());
  CHECK_EQ(get(file), std::string("one"));
  auto names = platform::list_regular_files(folder);
  REQUIRE(names.ok());
  REQUIRE(names->size() == 1);
  const std::u8string expected = foreign_name().u8string();
  CHECK_EQ(names->front(), std::string(expected.begin(), expected.end()));
  // A refusal names the file as well, and is no exception.
  CHECK_EQ(platform::read_file(folder / "none").error.code, ErrorCode::NotFound);
  CHECK_EQ(platform::ensure_directory(file).error.code, ErrorCode::InvalidArgument);
  CHECK(platform::remove_file_if_present(file).ok());
  CHECK(!platform::path_exists(file));
}

GPF_TEST(platform, an_ended_child_keeps_its_exit_code) {
  TempDirectory directory("platform-child");
  const std::string helper = GPF_CRASH_HELPER_PATH;
  auto child = platform::spawn_process(helper, {"no-such-command"}, directory.child("out.txt"),
                                       directory.child("err.txt"));
  REQUIRE(child.ok());
  bool exited = false;
  while (!exited) {
    auto state = platform::process_has_exited(*child);
    REQUIRE(state.ok());
    exited = *state;
    std::this_thread::yield();
  }
  CHECK(child->exit_code != 0);
  const int code = child->exit_code;
  auto again = platform::process_has_exited(*child);
  REQUIRE(again.ok());
  CHECK(*again);
  auto waited = platform::wait_process(*child);
  REQUIRE(waited.ok());
  CHECK_EQ(*waited, code);
  auto twice = platform::wait_process(*child);
  REQUIRE(twice.ok());
  CHECK_EQ(*twice, code);
  platform::ProcessHandle nobody;
  CHECK_EQ(platform::wait_process(nobody).error.code, ErrorCode::InvalidArgument);
}

GPF_TEST(platform, a_child_that_has_ended_by_itself_can_be_terminated) {
  TempDirectory directory("platform-terminate");
  auto child = platform::spawn_process(GPF_CRASH_HELPER_PATH, {"no-such-command"},
                                       directory.child("out.txt"), directory.child("err.txt"));
  REQUIRE(child.ok());
#if defined(_WIN32)
  // Looked at without reaping it: the handle stays as the library gave it out.
  REQUIRE(WaitForSingleObject(reinterpret_cast<HANDLE>(child->handle), 20000) == WAIT_OBJECT_0);
#endif
  CHECK(platform::terminate_process(*child).ok());
  CHECK(!child->valid());
}

#if defined(GPF_CTL_PATH)
GPF_TEST(platform, an_argument_reaches_the_program_as_it_was_given) {
  TempDirectory directory("platform-arguments");
  const std::vector<std::string> names{"50%TEMP%.json", "a & b.json", "two  blanks.json", "^caret!.json"};
  for (const std::string& name : names) {
    const fs::path out = directory.child(name);
    auto code = platform::run_process(GPF_CTL_PATH, {"scenario", "--seed", "1", "--sites", "1", "--bundles",
                                                     "1", "--out", out.string()});
    REQUIRE(code.ok());
    CHECK_EQ(*code, 0);
    CHECK(platform::path_exists(out));
  }
  CHECK_EQ(platform::run_process(GPF_CTL_PATH, {"a\"b"}).error.code, ErrorCode::InvalidArgument);
  CHECK_EQ(platform::run_process(GPF_CTL_PATH, {"a\nb"}).error.code, ErrorCode::InvalidArgument);
}

GPF_TEST(platform, a_program_in_a_folder_with_foreign_letters_is_started) {
  TempDirectory directory("platform-program");
  const fs::path folder = directory.path() / foreign_name();
  fs::create_directories(folder);
  const fs::path original = fs::path(GPF_CTL_PATH);
  const fs::path program = folder / original.filename();
  auto bytes = platform::read_file(original);
  REQUIRE(bytes.ok());
  {
    std::ofstream copy(program, std::ios::binary);
    copy << *bytes;
  }
  fs::permissions(program, fs::perms::owner_all);
  const std::u8string text = program.u8string();
  const std::string name(text.begin(), text.end());
  const std::vector<std::string> arguments{"scenario", "--seed", "1", "--out",
                                           directory.child("plan.json").string()};
  auto code = platform::run_process(name, arguments);
  REQUIRE(code.ok());
  CHECK_EQ(*code, 0);
  auto child = platform::spawn_process(name, arguments, folder / "out.txt", folder / "err.txt");
  REQUIRE(child.ok());
  auto waited = platform::wait_process(*child);
  REQUIRE(waited.ok());
  CHECK_EQ(*waited, 0);
}
#endif

#if defined(_WIN32)
GPF_TEST(platform, a_held_file_is_not_a_missing_file) {
  TempDirectory directory("platform-held");
  const fs::path file = directory.child("manifest");
  put(file, "{}");
  Held held(file);
  REQUIRE(held.ok());
  CHECK(platform::path_exists(file));
  CHECK(platform::read_file(file).error.code != ErrorCode::NotFound);
  CHECK(!platform::read_file(file).ok());
  CHECK(!platform::remove_file_if_present(file).ok());
  held.release();
  CHECK_EQ(get(file), std::string("{}"));
}

GPF_TEST(platform, a_file_that_is_held_for_a_moment_is_waited_for) {
  TempDirectory directory("platform-moment");
  const fs::path file = directory.child("manifest");
  put(file, "old");
  for (int step = 0; step < 3; ++step) {
    Held held(file);
    REQUIRE(held.ok());
    std::thread release([&held] {
      Sleep(40);
      held.release();
    });
    Status status;
    if (step == 0) status = platform::append_file_durable(file, "+1");
    if (step == 1) status = platform::write_file_atomic(file, "new");
    std::string text = step == 2 ? get(file) : std::string();
    release.join();
    CHECK(status.ok());
    if (step == 2) CHECK_EQ(text, std::string("new"));
  }
}

GPF_TEST(platform, a_denied_file_is_reported_as_denied) {
  TempDirectory directory("platform-denied");
  const fs::path file = directory.child("manifest");
  put(file, "old");
  REQUIRE(SetFileAttributesW(file.c_str(), FILE_ATTRIBUTE_READONLY) != 0);
  CHECK_EQ(platform::append_file_durable(file, "x").error.code, ErrorCode::PermissionDenied);
  CHECK_EQ(get(file), std::string("old"));
  REQUIRE(SetFileAttributesW(file.c_str(), FILE_ATTRIBUTE_NORMAL) != 0);
}
#endif
