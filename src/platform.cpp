#include "gpf/platform.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <system_error>

#if defined(_WIN32)
#if !defined(NOMINMAX)
#define NOMINMAX
#endif
#include <windows.h>
#include <fcntl.h>
#include <io.h>
#include <process.h>
#else
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace gpf::platform {
namespace {

Status io_failure(const std::string& message, const std::filesystem::path& path,
                  const std::error_code& code = {}) {
  const std::string detail = path_text(path) + (code ? " (" + code.message() + ")" : std::string());
  // Compared as conditions: on Windows the value of the code is a Windows error number.
  if (code == std::errc::no_space_on_device) {
    return Status::failure(ErrorCode::DiskFull, message, detail);
  }
  if (code == std::errc::permission_denied || code == std::errc::operation_not_permitted) {
    return Status::failure(ErrorCode::PermissionDenied, message, detail);
  }
  return Status::failure(ErrorCode::IoError, message, detail);
}

// The reason the C library gives for the call that just failed.
std::error_code last_stdio_error() { return std::error_code(errno, std::generic_category()); }

bool is_missing(const std::error_code& code) {
  return code == std::errc::no_such_file_or_directory || code == std::errc::not_a_directory;
}

// A name of its own for every write: two processes that publish the same file at the same moment
// must not write into one temporary file.
std::filesystem::path temporary_sibling(const std::filesystem::path& destination) {
  static std::atomic<std::uint64_t> counter{0};
#if defined(_WIN32)
  const long long process = ::_getpid();
#else
  const long long process = ::getpid();
#endif
  std::filesystem::path temporary = destination;
  temporary += "." + std::to_string(process) + "-" + std::to_string(++counter) + ".tmp";
  return temporary;
}

void remove_quietly(const std::filesystem::path& path) {
  std::error_code ignored;
  std::filesystem::remove(path, ignored);
}

#if defined(_WIN32)
std::error_code windows_error(DWORD code) {
  return std::error_code(static_cast<int>(code), std::system_category());
}

// How often a file is asked for again that another program holds for a moment: a scanner, a backup,
// an inspection of the store. The pauses grow, because a scanner looks at the file again after every
// attempt: asked every millisecond, it never lets go.
constexpr int kHeldFileAttempts = 60;

void pause_before_attempt(int attempt) { Sleep(attempt < 7 ? 1u << (attempt - 1) : 64u); }

bool held_by_another(DWORD code) {
  return code == ERROR_SHARING_VIOLATION || code == ERROR_LOCK_VIOLATION;
}

// Opens with full sharing. The checked variant of fopen takes a file that is written for itself
// alone, so an inspection of the store made the next commit fail, and the other way round.
std::FILE* open_file(const std::filesystem::path& path, const char* mode, std::error_code* error) {
  const bool reads = mode[0] == 'r';
  const bool appends = mode[0] == 'a';
  HANDLE handle = INVALID_HANDLE_VALUE;
  for (int attempt = 1;; ++attempt) {
    handle = CreateFileW(path.c_str(), reads ? GENERIC_READ : GENERIC_WRITE,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                         reads ? OPEN_EXISTING : (appends ? OPEN_ALWAYS : CREATE_ALWAYS),
                         FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle != INVALID_HANDLE_VALUE) break;
    const DWORD code = GetLastError();
    // While a file is replaced its name can be gone for an instant, so a missing one is looked for again.
    const bool again = held_by_another(code) || (reads && code == ERROR_FILE_NOT_FOUND && attempt < 3);
    if (!again || attempt == kHeldFileAttempts) {
      *error = windows_error(code);
      return nullptr;
    }
    pause_before_attempt(attempt);
  }
  const int flags = _O_BINARY | (reads ? _O_RDONLY : _O_WRONLY) | (appends ? _O_APPEND : 0);
  const int descriptor = _open_osfhandle(reinterpret_cast<std::intptr_t>(handle), flags);
  if (descriptor == -1) {
    *error = last_stdio_error();
    CloseHandle(handle);
    return nullptr;
  }
  std::FILE* file = _fdopen(descriptor, mode);
  if (file == nullptr) {
    *error = last_stdio_error();
    _close(descriptor);
  }
  return file;
}

// FILE_RENAME_INFO as the class FileRenameInfoEx reads it; older SDK headers do not name it.
struct RenameRequest {
  DWORD flags;
  HANDLE root;
  DWORD name_bytes;
  WCHAR name[1];
};
constexpr DWORD kRenameReplaceIfExists = 0x1;
constexpr DWORD kRenamePosixSemantics = 0x2;
constexpr int kFileRenameInfoEx = 22;

// Renames over the target so that a reader which has it open keeps what it opened. Returns the
// Windows error, or ERROR_SUCCESS.
DWORD rename_over(const std::filesystem::path& from, const std::wstring& target) {
  const HANDLE handle = CreateFileW(from.c_str(), DELETE | SYNCHRONIZE,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
                                    nullptr);
  if (handle == INVALID_HANDLE_VALUE) return GetLastError();
  const std::size_t name_bytes = target.size() * sizeof(WCHAR);
  const RenameRequest head{kRenameReplaceIfExists | kRenamePosixSemantics, nullptr,
                           static_cast<DWORD>(name_bytes), {}};
  std::vector<unsigned char> request(offsetof(RenameRequest, name) + name_bytes + sizeof(WCHAR));
  std::memcpy(request.data(), &head, offsetof(RenameRequest, name));
  std::memcpy(request.data() + offsetof(RenameRequest, name), target.c_str(),
              name_bytes + sizeof(WCHAR));
  const BOOL renamed =
      SetFileInformationByHandle(handle, static_cast<FILE_INFO_BY_HANDLE_CLASS>(kFileRenameInfoEx),
                                 request.data(), static_cast<DWORD>(request.size()));
  const DWORD code = renamed ? ERROR_SUCCESS : GetLastError();
  CloseHandle(handle);
  return code;
}

DWORD replace_file(const std::filesystem::path& temporary, const std::filesystem::path& destination) {
  std::error_code absolute_error;
  std::filesystem::path target = std::filesystem::absolute(destination, absolute_error);
  const std::wstring name = target.make_preferred().wstring();
  for (int attempt = 1; !absolute_error; ++attempt) {
    const DWORD code = rename_over(temporary, name);
    if (code == ERROR_INVALID_PARAMETER || code == ERROR_INVALID_FUNCTION || code == ERROR_NOT_SUPPORTED) break;
    if (code == ERROR_SUCCESS || (!held_by_another(code) && code != ERROR_ACCESS_DENIED) ||
        attempt == kHeldFileAttempts) {
      return code;
    }
    // A file filter of the system may keep the old file although no program has it open, and lets go
    // of it when somebody opens it.
    const HANDLE old = CreateFileW(name.c_str(), DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (old != INVALID_HANDLE_VALUE) CloseHandle(old);
    pause_before_attempt(attempt);
  }
  // A volume that does not know that request still knows this one. It is the second choice: for a
  // moment a reader finds neither the old file nor the new one.
  if (MoveFileExW(temporary.c_str(), destination.c_str(),
                  MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) == 0) {
    return GetLastError();
  }
  return ERROR_SUCCESS;
}

// UTF-8, or the code page of the system for a text that is none.
std::wstring wide_text(std::string_view text) {
  if (text.empty()) return {};
  for (const UINT page : {static_cast<UINT>(CP_UTF8), static_cast<UINT>(CP_ACP)}) {
    const DWORD flags = page == CP_UTF8 ? MB_ERR_INVALID_CHARS : 0;
    const int size = static_cast<int>(text.size());
    const int needed = MultiByteToWideChar(page, flags, text.data(), size, nullptr, 0);
    if (needed <= 0) continue;
    std::wstring wide(static_cast<std::size_t>(needed), L'\0');
    MultiByteToWideChar(page, flags, text.data(), size, wide.data(), needed);
    return wide;
  }
  return {};
}
#else
std::FILE* open_file(const std::filesystem::path& path, const char* mode, std::error_code* error) {
  std::FILE* file = std::fopen(path.c_str(), mode);
  if (file == nullptr) *error = last_stdio_error();
  return file;
}

// Waits for a child, also when a signal arrives meanwhile.
pid_t wait_for_child(pid_t pid, int* status, int options) {
  pid_t result = ::waitpid(pid, status, options);
  while (result < 0 && errno == EINTR) result = ::waitpid(pid, status, options);
  return result;
}
#endif

}  // namespace

std::string path_text(const std::filesystem::path& path) {
  const std::u8string text = path.u8string();
  return std::string(text.begin(), text.end());
}

std::filesystem::path path_from_text(std::string_view text) {
#if defined(_WIN32)
  return std::filesystem::path(wide_text(text));
#else
  return std::filesystem::path(text);
#endif
}

Result<std::string> read_file(const std::filesystem::path& path, std::uint64_t max_bytes) {
  const auto refuse_size = [&path](std::uintmax_t size) {
    return Result<std::string>::failure(ErrorCode::TooLarge, "file exceeds the read limit",
                                        path_text(path) + " (" + std::to_string(size) + " bytes)");
  };
  // The size of the name is only a first look. What counts is what the open file holds: another
  // process may put a longer file in its place in between.
  std::error_code size_error;
  const std::uintmax_t size = std::filesystem::file_size(path, size_error);
  if (!size_error && size > max_bytes) return refuse_size(size);
  std::error_code open_error;
  std::FILE* file = open_file(path, "rb", &open_error);
  if (file == nullptr) {
    if (is_missing(open_error)) {
      return Result<std::string>::failure(ErrorCode::NotFound, "file does not exist", path_text(path));
    }
    return Result<std::string>::failure(
        io_failure("cannot open file for reading", path, open_error).error);
  }
  std::string content;
  if (!size_error) content.reserve(static_cast<std::size_t>(size));
  char buffer[16384];
  std::size_t count = 0;
  while ((count = std::fread(buffer, 1, sizeof(buffer), file)) > 0) {
    if (count > max_bytes - content.size()) {
      std::fclose(file);
      return refuse_size(static_cast<std::uintmax_t>(content.size()) + count);
    }
    content.append(buffer, count);
  }
  const bool failed = std::ferror(file) != 0;
  const std::error_code read_error = failed ? last_stdio_error() : std::error_code();
  std::fclose(file);
  if (failed) {
    return Result<std::string>::failure(
        io_failure("cannot read file completely", path, read_error).error);
  }
  return Result<std::string>::success(std::move(content));
}

Status write_file_atomic(const std::filesystem::path& destination, std::string_view content) {
  const std::filesystem::path temporary = temporary_sibling(destination);
  {
    std::error_code open_error;
    std::FILE* file = open_file(temporary, "wb", &open_error);
    if (file == nullptr) {
      return io_failure("cannot open temporary file for writing", temporary, open_error);
    }
    if (!content.empty()) {
      const std::size_t written = std::fwrite(content.data(), 1, content.size(), file);
      if (written != content.size()) {
        const std::error_code error = last_stdio_error();
        std::fclose(file);
        remove_quietly(temporary);
        return io_failure("short write while writing temporary file", temporary, error);
      }
    }
    if (std::fflush(file) != 0) {
      const std::error_code error = last_stdio_error();
      std::fclose(file);
      remove_quietly(temporary);
      return io_failure("cannot flush temporary file", temporary, error);
    }
#if defined(_WIN32)
    if (_commit(_fileno(file)) != 0) {
      const std::error_code error = last_stdio_error();
      std::fclose(file);
      remove_quietly(temporary);
      return io_failure("cannot flush temporary file to disk", temporary, error);
    }
#else
    if (::fsync(fileno(file)) != 0) {
      const std::error_code error = last_stdio_error();
      std::fclose(file);
      remove_quietly(temporary);
      return io_failure("cannot flush temporary file to disk", temporary, error);
    }
#endif
    if (std::fclose(file) != 0) {
      const std::error_code error = last_stdio_error();
      remove_quietly(temporary);
      return io_failure("cannot close temporary file", temporary, error);
    }
  }
#if defined(_WIN32)
  // std::filesystem::rename does not replace an existing destination on Windows.
  const DWORD replaced = replace_file(temporary, destination);
  if (replaced != ERROR_SUCCESS) {
    remove_quietly(temporary);
    return io_failure("cannot replace destination file", destination, windows_error(replaced));
  }
#else
  std::error_code rename_error;
  std::filesystem::rename(temporary, destination, rename_error);
  if (rename_error) {
    remove_quietly(temporary);
    return io_failure("cannot replace destination file", destination, rename_error);
  }
#endif
  return sync_directory(destination.parent_path());
}

Status append_file_durable(const std::filesystem::path& path, std::string_view bytes) {
  std::error_code open_error;
  std::FILE* file = open_file(path, "ab", &open_error);
  if (file == nullptr) {
    return io_failure("cannot open file for appending", path, open_error);
  }
  if (!bytes.empty()) {
    const std::size_t written = std::fwrite(bytes.data(), 1, bytes.size(), file);
    if (written != bytes.size()) {
      const std::error_code error = last_stdio_error();
      std::fclose(file);
      return io_failure("short write while appending", path, error);
    }
  }
  if (std::fflush(file) != 0) {
    const std::error_code error = last_stdio_error();
    std::fclose(file);
    return io_failure("cannot flush appended data", path, error);
  }
#if defined(_WIN32)
  if (_commit(_fileno(file)) != 0) {
    const std::error_code error = last_stdio_error();
    std::fclose(file);
    return io_failure("cannot flush appended data to disk", path, error);
  }
#else
  if (::fsync(fileno(file)) != 0) {
    const std::error_code error = last_stdio_error();
    std::fclose(file);
    return io_failure("cannot flush appended data to disk", path, error);
  }
#endif
  if (std::fclose(file) != 0) {
    return io_failure("cannot close appended file", path, last_stdio_error());
  }
  return Status::success();
}

Status sync_directory(const std::filesystem::path& directory) {
#if defined(_WIN32)
  // Windows offers no portable directory flush. The file itself was flushed and the rename is
  // atomic; the directory entry durability is left to the platform, and that limitation is
  // documented rather than papered over.
  (void)directory;
  return Status::success();
#else
  // The parent of a bare file name is empty and means the current directory.
  const int descriptor = ::open(directory.empty() ? "." : directory.c_str(), O_RDONLY);
  if (descriptor < 0) {
    return Status::failure(ErrorCode::IoError, "cannot open directory for synchronization",
                           directory.string());
  }
  errno = 0;
  const int result = ::fsync(descriptor);
  const int fsync_error = errno;
  ::close(descriptor);
  if (result != 0) {
    // Some filesystems cannot express directory durability and answer EINVAL/ENOTSUP. That is a
    // capability limit of the filesystem, not an I/O failure, so it is treated as a documented
    // no-op: the file itself was already flushed and the rename was atomic. Any other error is a
    // real failure and is reported as one.
    if (fsync_error == EINVAL || fsync_error == ENOTSUP || fsync_error == EOPNOTSUPP) {
      return Status::success();
    }
    return Status::failure(ErrorCode::IoError, "cannot synchronize directory",
                           directory.string() + " (errno " + std::to_string(fsync_error) + ")");
  }
  return Status::success();
#endif
}

Status truncate_file(const std::filesystem::path& path, std::uint64_t size) {
  std::error_code error;
  std::filesystem::resize_file(path, size, error);
  if (error) return io_failure("cannot truncate file", path, error);
  return Status::success();
}

Result<std::uint64_t> file_size(const std::filesystem::path& path) {
  std::error_code error;
  const std::uintmax_t size = std::filesystem::file_size(path, error);
  if (error) {
    if (is_missing(error)) {
      return Result<std::uint64_t>::failure(ErrorCode::NotFound, "cannot determine file size",
                                            path_text(path));
    }
    return Result<std::uint64_t>::failure(io_failure("cannot determine file size", path, error).error);
  }
  return Result<std::uint64_t>::success(static_cast<std::uint64_t>(size));
}

bool path_exists(const std::filesystem::path& path) {
#if defined(_WIN32)
  // Asked directly: one of the standard libraries reports a file it may not examine as missing.
  if (GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES) return true;
  return !is_missing(windows_error(GetLastError()));
#else
  struct stat information {};
  return ::stat(path.c_str(), &information) == 0 || (errno != ENOENT && errno != ENOTDIR);
#endif
}

Status remove_file_if_present(const std::filesystem::path& path) {
  std::error_code error;
  std::filesystem::remove(path, error);
  if (error && !is_missing(error)) return io_failure("cannot remove file", path, error);
  // No error and nothing removed is a missing file only when it is really gone.
  if (path_exists(path)) return io_failure("cannot remove file", path);
  return Status::success();
}

Status ensure_directory(const std::filesystem::path& directory) {
  std::error_code error;
  if (std::filesystem::exists(directory, error)) {
    if (!std::filesystem::is_directory(directory, error)) {
      return Status::failure(ErrorCode::InvalidArgument, "path exists and is not a directory",
                             path_text(directory));
    }
    return Status::success();
  }
  std::filesystem::create_directories(directory, error);
  if (error) return io_failure("cannot create directory", directory, error);
  return Status::success();
}

Result<std::vector<std::string>> list_regular_files(const std::filesystem::path& directory) {
  std::error_code error;
  std::vector<std::string> names;
  std::filesystem::directory_iterator iterator(directory, error);
  for (const std::filesystem::directory_iterator end; !error && iterator != end;
       iterator.increment(error)) {
    std::error_code status_error;
    // The status of the entry itself: is_regular_file() of an entry follows a symbolic link and
    // reports on its target.
    if (!std::filesystem::is_regular_file(iterator->symlink_status(status_error))) continue;
    names.push_back(path_text(iterator->path().filename()));
  }
  if (error) {
    return Result<std::vector<std::string>>::failure(ErrorCode::IoError,
                                                     "cannot list directory", path_text(directory));
  }
  std::sort(names.begin(), names.end());
  return Result<std::vector<std::string>>::success(std::move(names));
}

bool is_regular_file(const std::filesystem::path& path) {
  std::error_code error;
  return std::filesystem::is_regular_file(path, error);
}

bool is_within_directory(const std::filesystem::path& directory,
                         const std::filesystem::path& candidate) {
  std::error_code error;
  const std::filesystem::path base = std::filesystem::weakly_canonical(directory, error);
  if (error) return false;
  const std::filesystem::path target = std::filesystem::weakly_canonical(candidate, error);
  if (error) return false;
  const std::filesystem::path relative = target.lexically_relative(base);
  if (relative.empty()) return target == base;
  // Compared as a component: a name may begin with two dots.
  if (*relative.begin() == std::filesystem::path("..")) return false;
  return !relative.is_absolute();
}

namespace {

#if defined(_WIN32)
std::string windows_quote(const std::string& value) {
  // CommandLineToArgvW rules: wrap in quotes and escape embedded quotes with backslashes.
  std::string out = "\"";
  std::size_t backslashes = 0;
  for (char c : value) {
    if (c == '\\') {
      ++backslashes;
      continue;
    }
    if (c == '"') {
      out.append(backslashes * 2 + 1, '\\');
      out.push_back('"');
      backslashes = 0;
      continue;
    }
    out.append(backslashes, '\\');
    backslashes = 0;
    out.push_back(c);
  }
  out.append(backslashes * 2, '\\');
  out.push_back('"');
  return out;
}

std::wstring windows_command_line(const std::string& program, const std::vector<std::string>& arguments) {
  std::string command = windows_quote(program);
  for (const std::string& argument : arguments) command += " " + windows_quote(argument);
  return wide_text(command);
}
#endif
}  // namespace

Result<int> run_process(const std::string& program, const std::vector<std::string>& arguments) {
  const auto quotable = [](const std::string& value) {
    if (value.empty() || value.size() > 32767) return false;
    if (value.find('"') != std::string::npos) return false;
    if (value.find('\n') != std::string::npos || value.find('\r') != std::string::npos) return false;
#if !defined(_WIN32)
    if (value.find('\'') != std::string::npos) return false;
#endif
    return true;
  };
  if (!quotable(program)) {
    return Result<int>::failure(ErrorCode::InvalidArgument, "program path cannot be quoted safely",
                                escape_preview(program));
  }
  for (const std::string& argument : arguments) {
    if (!quotable(argument)) {
      return Result<int>::failure(ErrorCode::InvalidArgument, "argument cannot be quoted safely",
                                  escape_preview(argument));
    }
  }
#if defined(_WIN32)
  // Started directly: cmd.exe replaces %NAME% inside quotes too, and a backslash at the end of an
  // argument takes the quote behind it.
  std::wstring line = windows_command_line(program, arguments);
  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  PROCESS_INFORMATION information{};
  if (!CreateProcessW(nullptr, line.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr, &startup,
                      &information)) {
    return Result<int>::failure(ErrorCode::Unavailable, "cannot start process",
                                program + " (windows error " + std::to_string(GetLastError()) + ")");
  }
  CloseHandle(information.hThread);
  ProcessHandle process;
  process.handle = reinterpret_cast<std::intptr_t>(information.hProcess);
  return wait_process(process);
#else
  std::string line = "'" + program + "'";
  for (const std::string& argument : arguments) line += " '" + argument + "'";
  const int status = std::system(line.c_str());
  if (status == -1) {
    return Result<int>::failure(ErrorCode::Unavailable, "cannot start process", program);
  }
  // The C library reports a wait status on POSIX: an exit code of 2 arrives as 512, and a signal
  // death arrives as the signal number. Decode it so callers see the exit code on every platform.
  int code = 0;
  if (WIFEXITED(status)) {
    code = WEXITSTATUS(status);
  } else if (WIFSIGNALED(status)) {
    code = 128 + WTERMSIG(status);
  } else {
    code = status;
  }
  return Result<int>::success(code);
#endif
}

Result<ProcessHandle> spawn_process(const std::string& program,
                                    const std::vector<std::string>& arguments,
                                    const std::filesystem::path& stdout_path,
                                    const std::filesystem::path& stderr_path) {
  if (!path_exists(path_from_text(program))) {
    return Result<ProcessHandle>::failure(ErrorCode::NotFound, "program does not exist", program);
  }
#if defined(_WIN32)
  SECURITY_ATTRIBUTES attributes{};
  attributes.nLength = sizeof(attributes);
  attributes.bInheritHandle = TRUE;
  HANDLE out = CreateFileW(stdout_path.wstring().c_str(), GENERIC_WRITE, FILE_SHARE_READ, &attributes,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (out == INVALID_HANDLE_VALUE) {
    return Result<ProcessHandle>::failure(ErrorCode::IoError, "cannot create the output file",
                                          path_text(stdout_path));
  }
  HANDLE err = CreateFileW(stderr_path.wstring().c_str(), GENERIC_WRITE, FILE_SHARE_READ, &attributes,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (err == INVALID_HANDLE_VALUE) {
    CloseHandle(out);
    return Result<ProcessHandle>::failure(ErrorCode::IoError, "cannot create the error file",
                                          path_text(stderr_path));
  }
  std::wstring line = windows_command_line(program, arguments);

  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  startup.dwFlags = STARTF_USESTDHANDLES;
  startup.hStdOutput = out;
  startup.hStdError = err;
  startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
  PROCESS_INFORMATION information{};
  const BOOL created = CreateProcessW(nullptr, line.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr,
                                      &startup, &information);
  CloseHandle(out);
  CloseHandle(err);
  if (!created) {
    return Result<ProcessHandle>::failure(ErrorCode::Unavailable, "cannot start the process",
                                          program + " (windows error " + std::to_string(GetLastError()) + ")");
  }
  CloseHandle(information.hThread);
  ProcessHandle handle;
  handle.handle = reinterpret_cast<std::intptr_t>(information.hProcess);
  return Result<ProcessHandle>::success(handle);
#else
  const pid_t pid = ::fork();
  if (pid < 0) {
    return Result<ProcessHandle>::failure(ErrorCode::Unavailable, "cannot fork", program);
  }
  if (pid == 0) {
    const int out = ::open(stdout_path.string().c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    const int err = ::open(stderr_path.string().c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (out >= 0) ::dup2(out, STDOUT_FILENO);
    if (err >= 0) ::dup2(err, STDERR_FILENO);
    std::vector<char*> argv;
    argv.push_back(const_cast<char*>(program.c_str()));
    for (const std::string& argument : arguments) argv.push_back(const_cast<char*>(argument.c_str()));
    argv.push_back(nullptr);
    ::execv(program.c_str(), argv.data());
    std::_Exit(127);
  }
  ProcessHandle handle;
  handle.handle = static_cast<std::intptr_t>(pid);
  return Result<ProcessHandle>::success(handle);
#endif
}

Result<int> wait_process(ProcessHandle& process) {
  if (process.waited) return Result<int>::success(process.exit_code);
  if (!process.valid()) {
    return Result<int>::failure(ErrorCode::InvalidArgument, "process handle is not valid");
  }
#if defined(_WIN32)
  const DWORD result = WaitForSingleObject(reinterpret_cast<HANDLE>(process.handle), INFINITE);
  if (result != WAIT_OBJECT_0) {
    return Result<int>::failure(ErrorCode::IoError, "waiting for the process failed");
  }
  DWORD code = 0;
  if (!GetExitCodeProcess(reinterpret_cast<HANDLE>(process.handle), &code)) {
    return Result<int>::failure(ErrorCode::IoError, "cannot read the process exit code");
  }
  CloseHandle(reinterpret_cast<HANDLE>(process.handle));
  process.handle = -1;
  process.waited = true;
  process.exit_code = static_cast<int>(code);
  return Result<int>::success(process.exit_code);
#else
  int status = 0;
  if (wait_for_child(static_cast<pid_t>(process.handle), &status, 0) < 0) {
    return Result<int>::failure(ErrorCode::IoError, "waiting for the process failed");
  }
  process.handle = -1;
  process.waited = true;
  process.exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
  return Result<int>::success(process.exit_code);
#endif
}

Result<bool> process_has_exited(ProcessHandle& process) {
  if (process.waited) return Result<bool>::success(true);
  if (!process.valid()) {
    return Result<bool>::failure(ErrorCode::InvalidArgument, "process handle is not valid");
  }
#if defined(_WIN32)
  const DWORD result = WaitForSingleObject(reinterpret_cast<HANDLE>(process.handle), 0);
  if (result == WAIT_TIMEOUT) return Result<bool>::success(false);
  if (result != WAIT_OBJECT_0) {
    return Result<bool>::failure(ErrorCode::IoError, "querying the process state failed");
  }
  DWORD code = 0;
  if (!GetExitCodeProcess(reinterpret_cast<HANDLE>(process.handle), &code)) {
    return Result<bool>::failure(ErrorCode::IoError, "cannot read the process exit code");
  }
  CloseHandle(reinterpret_cast<HANDLE>(process.handle));
  process.handle = -1;
  process.waited = true;
  process.exit_code = static_cast<int>(code);
  return Result<bool>::success(true);
#else
  int status = 0;
  const pid_t pid = wait_for_child(static_cast<pid_t>(process.handle), &status, WNOHANG);
  if (pid == 0) return Result<bool>::success(false);
  if (pid < 0) {
    return Result<bool>::failure(ErrorCode::IoError, "querying the process state failed");
  }
  process.handle = -1;
  process.waited = true;
  process.exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
  return Result<bool>::success(true);
#endif
}

Status terminate_process(ProcessHandle& process) {
  if (!process.valid()) return Status::success();
#if defined(_WIN32)
  const HANDLE child = reinterpret_cast<HANDLE>(process.handle);
  // A process that has ended by itself needs no termination and refuses it. One that is ended keeps
  // its files until it is gone, so that is waited for, as on POSIX.
  const BOOL terminated = TerminateProcess(child, 1) || WaitForSingleObject(child, 0) == WAIT_OBJECT_0;
  if (terminated) (void)WaitForSingleObject(child, INFINITE);
  CloseHandle(child);
  process.handle = -1;
  if (!terminated) {
    return Status::failure(ErrorCode::IoError, "cannot terminate the process");
  }
  return Status::success();
#else
  const pid_t pid = static_cast<pid_t>(process.handle);
  process.handle = -1;
  if (::kill(pid, SIGTERM) != 0) {
    return Status::failure(ErrorCode::IoError, "cannot terminate the process");
  }
  // The child is our own and terminates on SIGTERM, so waiting for it reaps the process instead of
  // leaving a zombie behind. Termination is requested, never raced against a clock.
  int status = 0;
  (void)wait_for_child(pid, &status, 0);
  return Status::success();
#endif
}

Millis system_now_millis() {
  using namespace std::chrono;
  return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

void exit_immediately(int code) { std::_Exit(code); }

}  // namespace gpf::platform
