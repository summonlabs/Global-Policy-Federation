#pragma once
// What the store and the recovery cases share: options, whole directories as bytes, manifests with
// a recomputed digest, and a log that takes only part of a write.

#include "fixtures.hpp"
#include "gpf/platform.hpp"
#include "gpf/store.hpp"
#include "test_support.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <string>
#include <utility>
#include <vector>

#if defined(_WIN32)
#if !defined(NOMINMAX)
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <csignal>
#include <sys/resource.h>
#endif

namespace store_kit {

using namespace gpf;

inline constexpr std::size_t kHeader = 38;

inline StoreOpenOptions options_for(const std::filesystem::path& directory, std::uint64_t seed) {
  IdGenerator ids(seed);
  StoreOpenOptions options;
  options.directory = directory;
  options.identity.id.value = ids.next();
  options.identity.federation.value = ids.next();
  options.identity.member.value = ids.next();
  options.identity.site.value = ids.next();
  options.identity.created_at = Timestamp{1'700'000'000'000};
  return options;
}

inline constexpr Timestamp kAt{1'700'000'000'000};

inline std::string numbered(int number) { return "{\"record\":" + std::to_string(number) + "}"; }

inline Status put(DurableStore& store, int number) {
  return store.append(StoreRecordKind::SiteDescriptor, numbered(number), kAt);
}

inline std::string bytes_of(const std::filesystem::path& path) {
  auto text = platform::read_file(path);
  return text.ok() ? *text : std::string("<unreadable>");
}

inline void write_bytes(const std::filesystem::path& path, const std::string& content) {
  std::ofstream stream(path, std::ios::binary | std::ios::trunc);
  stream.write(content.data(), static_cast<std::streamsize>(content.size()));
}

using Files = std::map<std::string, std::string>;

inline Files files_of(const std::filesystem::path& directory) {
  Files files;
  std::error_code error;
  for (const auto& entry : std::filesystem::directory_iterator(directory, error)) {
    files[entry.path().filename().string()] = bytes_of(entry.path());
  }
  return files;
}

inline void put_files(const std::filesystem::path& directory, const Files& files) {
  std::error_code error;
  std::filesystem::remove_all(directory, error);
  std::filesystem::create_directories(directory, error);
  for (const auto& file : files) write_bytes(directory / file.first, file.second);
}

inline std::size_t count_files(const std::filesystem::path& directory, const std::string& prefix) {
  std::size_t count = 0;
  for (const auto& file : files_of(directory)) {
    if (file.first.rfind(prefix, 0) == 0) ++count;
  }
  return count;
}

// A store with the given number of records, closed. Returns its files.
inline Files written_store(const StoreOpenOptions& options, int records) {
  {
    auto store = DurableStore::open(options);
    if (!store.ok()) return {};
    for (int number = 1; number <= records; ++number) {
      if (!put(*store, number).ok()) return {};
    }
  }
  return files_of(options.directory);
}

// Where each record of a log begins, and the end of the log as the last entry.
inline std::vector<std::size_t> record_starts(const std::string& log) {
  std::vector<std::size_t> starts;
  std::size_t offset = 0;
  while (offset + kHeader <= log.size()) {
    starts.push_back(offset);
    std::size_t length = 0;
    for (std::size_t i = 0; i < 4; ++i) {
      length |= static_cast<std::size_t>(static_cast<unsigned char>(log[offset + 6 + i])) << (i * 8);
    }
    offset += kHeader + length;
  }
  starts.push_back(log.size());
  return starts;
}

// Changes fields of a manifest and gives it the digest that belongs to them.
inline std::string edited_manifest(const std::string& manifest,
                                   const std::vector<std::pair<std::string, JsonValue>>& changes) {
  auto parsed = JsonValue::parse(manifest);
  if (!parsed.ok()) return {};
  for (const auto& change : changes) parsed->set_field(change.first, change.second);
  JsonValue::Object fields;
  for (const auto& field : parsed->object_items()) {
    if (field.first != "digest") fields.push_back(field);
  }
  const JsonValue without = JsonValue::object(std::move(fields));
  parsed->set_field("digest", JsonValue::text(Sha256::hash(without.dump(true)).to_hex()));
  return parsed->dump(true);
}

// While it lives, the file takes no byte from the given offset on: what a full disk does to a write
// that began before that offset.
class NoRoomFrom {
 public:
#if defined(_WIN32)
  NoRoomFrom(const std::filesystem::path& path, std::uint64_t offset) {
    handle_ = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE,
                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                          FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle_ == INVALID_HANDLE_VALUE) return;
    OVERLAPPED range{};
    range.Offset = static_cast<DWORD>(offset & 0xFFFFFFFFu);
    range.OffsetHigh = static_cast<DWORD>(offset >> 32);
    active_ = LockFileEx(handle_, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1u << 30, 0,
                         &range) != 0;
  }
  ~NoRoomFrom() {
    if (handle_ != INVALID_HANDLE_VALUE) CloseHandle(handle_);
  }
#else
  NoRoomFrom(const std::filesystem::path&, std::uint64_t offset) {
    std::signal(SIGXFSZ, SIG_IGN);
    if (::getrlimit(RLIMIT_FSIZE, &before_) != 0) return;
    rlimit limit = before_;
    limit.rlim_cur = static_cast<rlim_t>(offset);
    active_ = ::setrlimit(RLIMIT_FSIZE, &limit) == 0;
  }
  ~NoRoomFrom() {
    if (active_) ::setrlimit(RLIMIT_FSIZE, &before_);
  }
#endif
  NoRoomFrom(const NoRoomFrom&) = delete;
  NoRoomFrom& operator=(const NoRoomFrom&) = delete;
  bool active() const { return active_; }

 private:
#if defined(_WIN32)
  HANDLE handle_{INVALID_HANDLE_VALUE};
#else
  rlimit before_{};
#endif
  bool active_{false};
};

// The released header has neither of these two; there the case goes on without them and fails.
template <class Options>
void inspect_only(Options& options) {
  if constexpr (requires { options.read_only = true; }) options.read_only = true;
}

template <class Store>
Result<PersistedSiteState> whole_state(const Store& store) {
  if constexpr (requires { recover_site_state(store); }) {
    return recover_site_state(store);
  } else {
    return replay_records(store.identity(), store.records());
  }
}

}  // namespace store_kit
