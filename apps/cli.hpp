#pragma once
// Command line handling shared by gpfctl, gpf-federation and gpf-site.
//
// Arguments and paths are UTF-8 text on every platform. An option that is unknown, repeated,
// incomplete or out of range is a problem the program reports before it opens or writes anything,
// never a value that is guessed at.

#include "gpf/base.hpp"

#if defined(_WIN32)
#if !defined(NOMINMAX)
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>
#endif

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <initializer_list>
#include <map>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace gpf::cli {

// The arguments as UTF-8. On Windows main() receives them in the code page of the machine, which
// drops every letter that code page does not have, so the wide command line is read instead.
inline std::vector<std::string> arguments_of(int argc, char** argv) {
  std::vector<std::string> out;
#if defined(_WIN32)
  int count = 0;
  wchar_t** wide = CommandLineToArgvW(GetCommandLineW(), &count);
  if (wide != nullptr) {
    for (int i = 0; i < count; ++i) {
      const int length = static_cast<int>(std::wstring_view(wide[i]).size());
      std::string text;
      if (length > 0) {
        const int size = WideCharToMultiByte(CP_UTF8, 0, wide[i], length, nullptr, 0, nullptr, nullptr);
        text.resize(static_cast<std::size_t>(size));
        WideCharToMultiByte(CP_UTF8, 0, wide[i], length, text.data(), size, nullptr, nullptr);
      }
      out.push_back(std::move(text));
    }
    LocalFree(wide);
    return out;
  }
#endif
  for (int i = 0; i < argc; ++i) out.emplace_back(argv[i]);
  return out;
}

inline std::filesystem::path path_of(const std::string& text) {
  return std::filesystem::path(std::u8string(text.begin(), text.end()));
}

struct OptionRule {
  const char* name;
  bool takes_value;
};

struct CommandLine {
  std::map<std::string, std::string> options;
  std::vector<std::string> positional;
  std::string problem;  // empty when every argument was understood

  bool has(const std::string& key) const { return options.count(key) != 0; }
  const std::string& text(const std::string& key) const { return options.at(key); }
};

// Reads "--name value", "--name=value" and "--flag". A value that begins with two dashes is written
// with the equals sign, so a forgotten value never swallows the option that follows it.
inline CommandLine parse_command_line(const std::vector<std::string>& arguments, std::size_t start,
                                      std::initializer_list<OptionRule> known,
                                      std::size_t positional_count = 0) {
  CommandLine line;
  for (std::size_t i = start; i < arguments.size(); ++i) {
    const std::string& argument = arguments[i];
    if (argument.rfind("--", 0) != 0) {
      if (line.positional.size() == positional_count) {
        line.problem = "unexpected argument '" + argument + "'";
        return line;
      }
      line.positional.push_back(argument);
      continue;
    }
    const std::size_t equals = argument.find('=');
    const std::string name =
        argument.substr(2, equals == std::string::npos ? std::string::npos : equals - 2);
    const OptionRule* rule = nullptr;
    for (const OptionRule& candidate : known) {
      if (name == candidate.name) rule = &candidate;
    }
    if (rule == nullptr) {
      line.problem = "unknown option --" + name;
      return line;
    }
    if (line.has(name)) {
      line.problem = "option --" + name + " is given more than once";
      return line;
    }
    std::string value;
    if (!rule->takes_value) {
      if (equals != std::string::npos) {
        line.problem = "option --" + name + " takes no value";
        return line;
      }
    } else {
      if (equals != std::string::npos) {
        value = argument.substr(equals + 1);
      } else if (i + 1 < arguments.size() && arguments[i + 1].rfind("--", 0) != 0) {
        value = arguments[++i];
      }
      if (value.empty()) {
        line.problem = "option --" + name + " needs a value";
        return line;
      }
    }
    line.options.emplace(name, std::move(value));
  }
  return line;
}

// Digits only: no sign, no blank, no trailing characters, no value beyond the maximum.
inline bool parse_whole_number(std::string_view text, std::uint64_t maximum, std::uint64_t& out) {
  if (text.empty()) return false;
  std::uint64_t value = 0;
  for (const char c : text) {
    if (c < '0' || c > '9') return false;
    const std::uint64_t digit = static_cast<std::uint64_t>(c - '0');
    if (value > (maximum - digit) / 10 || digit > maximum) return false;
    value = value * 10 + digit;
  }
  out = value;
  return true;
}

// Reads a numeric option into out, which keeps its default when the option is absent. A value the
// option cannot have becomes the problem of the command line.
inline void read_number(CommandLine& line, const std::string& key, std::uint64_t minimum,
                        std::uint64_t maximum, std::uint64_t& out) {
  if (!line.problem.empty() || !line.has(key)) return;
  std::uint64_t value = 0;
  if (!parse_whole_number(line.text(key), maximum, value) || value < minimum) {
    line.problem = "option --" + key + " needs a whole number from " + std::to_string(minimum) + " to " +
                   std::to_string(maximum) + ", not '" + line.text(key) + "'";
    return;
  }
  out = value;
}

// Text for a JSON document: bytes that are not UTF-8 (a file name may hold any) become escapes.
inline std::string printable(const std::string& text) {
  return is_valid_utf8(text) ? text : escape_preview(text, text.size());
}

// The first bytes of a text, never ending inside a character.
inline std::string clip(const std::string& text, std::size_t max_bytes) {
  if (text.size() <= max_bytes) return printable(text);
  std::size_t end = max_bytes;
  while (end > 0 && (static_cast<unsigned char>(text[end]) & 0xC0u) == 0x80u) --end;
  return printable(text.substr(0, end));
}

// Writes to standard output and reports whether the text got there. The stream's error mark is
// asked as well: some C runtimes lose the failure of a write before the flush.
inline bool print_text(const std::string& text) {
  const std::size_t written = std::fwrite(text.data(), 1, text.size(), stdout);
  const int flushed = std::fflush(stdout);
  return written == text.size() && flushed == 0 && std::ferror(stdout) == 0;
}

inline bool same_file(const std::filesystem::path& a, const std::filesystem::path& b) {
  std::error_code error;
  return std::filesystem::equivalent(a, b, error) && !error;
}

// True when the path names one of the files a store directory consists of.
inline bool is_store_file(const std::filesystem::path& directory, const std::filesystem::path& file) {
  const auto plain = [](const std::filesystem::path& path) {
    std::error_code error;
    const std::filesystem::path normal = std::filesystem::absolute(path, error).lexically_normal();
    return normal.has_filename() ? normal : normal.parent_path();
  };
  const std::filesystem::path parent = plain(file).parent_path();
  if (parent != plain(directory) && !same_file(parent, directory)) return false;
  const std::u8string raw = file.filename().u8string();
  const std::string name = to_lower_ascii(std::string(raw.begin(), raw.end()));
  return name == "manifest" || name == "lock" || name.rfind("snapshot-", 0) == 0 || name.rfind("wal-", 0) == 0;
}

}  // namespace gpf::cli
