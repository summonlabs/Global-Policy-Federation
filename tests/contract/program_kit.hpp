#pragma once
// Starts the built programs the way an operator does: a process of its own, arguments in UTF-8 and
// both streams in files. Nothing here looks at a clock: a wait ends when the child speaks or exits.

#include "fixtures.hpp"
#include "gpf/net.hpp"
#include "gpf/plan.hpp"
#include "gpf/platform.hpp"
#include "gpf/store.hpp"
#include "test_support.hpp"

#if defined(_WIN32)
#if !defined(NOMINMAX)
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace program_kit {

using namespace gpf;
using namespace gpf_test;

inline std::filesystem::path path_of(const std::string& utf8) {
  return std::filesystem::path(std::u8string(utf8.begin(), utf8.end()));
}

inline std::string text_of(const std::filesystem::path& path) {
  const std::u8string raw = path.u8string();
  return std::string(raw.begin(), raw.end());
}

inline std::string content_of(const std::filesystem::path& path) {
  auto text = platform::read_file(path, 64u * 1024u * 1024u);
  return text.ok() ? *text : std::string();
}

// The files of a directory with their bytes. The lock file belongs to whoever has the store open.
inline std::vector<std::pair<std::string, std::string>> contents_of(const std::filesystem::path& directory) {
  std::vector<std::pair<std::string, std::string>> files;
  std::error_code error;
  for (const auto& entry : std::filesystem::directory_iterator(directory, error)) {
    const std::string name = text_of(entry.path().filename());
    if (name != "LOCK") files.emplace_back(name, content_of(entry.path()));
  }
  std::sort(files.begin(), files.end());
  return files;
}

enum class Output { File, Refused };  // Refused: standard output is open for reading only

inline Result<platform::ProcessHandle> start(const std::string& program,
                                             const std::vector<std::string>& arguments,
                                             const std::filesystem::path& out_path,
                                             const std::filesystem::path& err_path,
                                             Output output = Output::File) {
  platform::ProcessHandle child;
#if defined(_WIN32)
  const auto quoted = [](const std::string& value) {
    std::string text = "\"";
    std::size_t backslashes = 0;
    for (const char c : value) {
      if (c == '\\') {
        ++backslashes;
        continue;
      }
      text.append(c == '"' ? backslashes * 2 + 1 : backslashes, '\\');
      text.push_back(c);
      backslashes = 0;
    }
    text.append(backslashes * 2, '\\');
    return text + "\"";
  };
  std::string command = quoted(program);
  for (const std::string& argument : arguments) command += " " + quoted(argument);
  std::wstring wide(static_cast<std::size_t>(MultiByteToWideChar(CP_UTF8, 0, command.c_str(), -1, nullptr, 0)), L'\0');
  MultiByteToWideChar(CP_UTF8, 0, command.c_str(), -1, wide.data(), static_cast<int>(wide.size()));

  SECURITY_ATTRIBUTES inherited{};
  inherited.nLength = sizeof(inherited);
  inherited.bInheritHandle = TRUE;
  (void)platform::write_file_atomic(out_path, "");
  const HANDLE out = CreateFileW(out_path.wstring().c_str(), output == Output::File ? GENERIC_WRITE : GENERIC_READ,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE, &inherited, OPEN_EXISTING,
                                 FILE_ATTRIBUTE_NORMAL, nullptr);
  const HANDLE err = CreateFileW(err_path.wstring().c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 &inherited, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  startup.dwFlags = STARTF_USESTDHANDLES;
  startup.hStdOutput = out;
  startup.hStdError = err;
  startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
  PROCESS_INFORMATION information{};
  const BOOL created = CreateProcessW(nullptr, wide.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr,
                                      nullptr, &startup, &information);
  if (out != INVALID_HANDLE_VALUE) CloseHandle(out);
  if (err != INVALID_HANDLE_VALUE) CloseHandle(err);
  if (!created) return Result<platform::ProcessHandle>::failure(ErrorCode::Unavailable, "cannot start " + program);
  CloseHandle(information.hThread);
  child.handle = reinterpret_cast<std::intptr_t>(information.hProcess);
#else
  const pid_t pid = ::fork();
  if (pid < 0) return Result<platform::ProcessHandle>::failure(ErrorCode::Unavailable, "cannot start " + program);
  if (pid == 0) {
    const int out = output == Output::File ? ::open(out_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644)
                                           : ::open("/dev/null", O_RDONLY);
    const int err = ::open(err_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (out >= 0) ::dup2(out, STDOUT_FILENO);
    if (err >= 0) ::dup2(err, STDERR_FILENO);
    std::vector<std::string> words{program};
    words.insert(words.end(), arguments.begin(), arguments.end());
    std::vector<char*> argv;
    for (std::string& word : words) argv.push_back(word.data());
    argv.push_back(nullptr);
    ::execv(program.c_str(), argv.data());
    std::_Exit(127);
  }
  child.handle = static_cast<std::intptr_t>(pid);
#endif
  return Result<platform::ProcessHandle>::success(child);
}

struct Ended {
  int code{-1};
  std::string out;
  std::string err;
};

inline std::filesystem::path stream_file(const TempDirectory& directory, const char* kind) {
  static int counter = 0;
  return directory.child(std::string("stream-") + std::to_string(++counter) + "." + kind);
}

// Runs a program to its end.
inline Ended run(const TempDirectory& directory, const std::string& program,
                 const std::vector<std::string>& arguments, Output output = Output::File) {
  const std::filesystem::path out = stream_file(directory, "out");
  const std::filesystem::path err = stream_file(directory, "err");
  Ended ended;
  auto child = start(program, arguments, out, err, output);
  if (!child.ok()) {
    ended.err = child.error.to_string();
    return ended;
  }
  auto code = platform::wait_process(*child);
  if (code.ok()) ended.code = *code;
  ended.out = content_of(out);
  ended.err = content_of(err);
  return ended;
}

inline std::string joined(const std::vector<std::string>& words) {
  std::string text;
  for (const std::string& word : words) text += (text.empty() ? "" : " ") + word;
  return text;
}

inline std::string field(const JsonValue& value, const std::string& key) {
  const JsonValue* found = value.find(key);
  return found != nullptr ? found->dump() : std::string("missing");
}

inline std::int64_t number(const JsonValue& value, const std::string& key) {
  const JsonValue* found = value.find(key);
  return found != nullptr && found->is_int() ? found->as_int() : std::int64_t{-1};
}

// A coordinator on a port the operating system chose; its readiness document names the port.
struct Coordinator {
  platform::ProcessHandle child;
  std::filesystem::path out;
  std::filesystem::path err;
  std::uint16_t port{0};

  std::string endpoint() const { return "127.0.0.1:" + std::to_string(port); }
  ~Coordinator() {
    if (child.valid()) (void)platform::terminate_process(child);
  }
};

inline bool start_coordinator(Coordinator& coordinator, const TempDirectory& directory,
                              const std::filesystem::path& plan, const std::filesystem::path& store,
                              int sessions) {
  coordinator.out = stream_file(directory, "out");
  coordinator.err = stream_file(directory, "err");
  auto child = start(GPF_FEDERATION_PATH,
                     {"serve", "--plan", text_of(plan), "--store", text_of(store), "--port", "0", "--sessions",
                      std::to_string(sessions)},
                     coordinator.out, coordinator.err);
  if (!child.ok()) return false;
  coordinator.child = *child;
  for (;;) {
    const std::string output = content_of(coordinator.out);
    const std::size_t end = output.find('\n');
    if (end != std::string::npos) {
      auto document = JsonValue::parse(output.substr(0, end));
      if (!document.ok() || field(*document, "event") != "\"listening\"") return false;
      coordinator.port = static_cast<std::uint16_t>(number(*document, "port"));
      return coordinator.port != 0;
    }
    auto exited = platform::process_has_exited(coordinator.child);
    if (!exited.ok() || *exited) return false;
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
}

// The summary a coordinator prints once its session budget is used up.
inline JsonValue summary_of(Coordinator& coordinator, int& code) {
  auto ended = platform::wait_process(coordinator.child);
  code = ended.ok() ? *ended : -1;
  const std::string output = content_of(coordinator.out);
  const std::size_t second = output.find('\n');
  auto document = JsonValue::parse(second == std::string::npos ? std::string() : output.substr(second + 1));
  return document.ok() ? *document : JsonValue::null();
}

inline std::vector<std::string> site_arguments(const std::filesystem::path& plan, const std::filesystem::path& store,
                                               const std::string& endpoint,
                                               const std::vector<std::string>& more = {}) {
  std::vector<std::string> arguments{"run",     "--plan",      text_of(plan), "--site-index", "0",
                                     "--store", text_of(store), "--connect",   endpoint};
  arguments.insert(arguments.end(), more.begin(), more.end());
  return arguments;
}

inline const std::string& capabilities() {
  static const std::string text = "power.metering=2.1.0,cooling.liquid=1.4.0";
  return text;
}

// One record as the write-ahead log holds it, for stores that are too long to write one by one.
inline std::string log_record(StoreRecordKind kind, const std::string& payload, std::uint64_t epoch,
                              std::uint64_t sequence) {
  std::string out = "GPF1";
  const auto put = [&out](std::uint64_t value, int bytes) {
    for (int i = 0; i < bytes; ++i) out.push_back(static_cast<char>((value >> (i * 8)) & 0xFFu));
  };
  put(static_cast<std::uint64_t>(kind), 1);
  put(0, 1);
  put(payload.size(), 4);
  put(crc32c(payload.data(), payload.size()), 4);
  put(epoch, 8);
  put(sequence, 8);
  put(1, 8);
  return out + payload;
}

}  // namespace program_kit
