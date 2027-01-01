// What codec.hpp promises: the same bytes on every platform, a bounded reader that rejects
// duplicates, and a shape check that says yes only to what this reader takes.

#include "test_support.hpp"

#include "gpf/base.hpp"
#include "gpf/codec.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace gpf;
using namespace gpf_test;

namespace {

// Equal lengths and equal beginnings: the comparison of two keys looks at every byte.
std::string long_key(std::size_t number) {
  std::array<char, 32> text{};
  std::snprintf(text.data(), text.size(), "key%017llu", static_cast<unsigned long long>(number));
  return std::string(text.data());
}

std::string object_text(std::size_t fields) {
  std::string text = "{";
  for (std::size_t i = 0; i < fields; ++i) {
    if (i != 0) text += ',';
    text += '"';
    text += long_key(i);
    text += "\":1";
  }
  text += '}';
  return text;
}

JsonValue random_value(Rng& rng, int depth) {
  switch (rng.below(depth >= 6 ? 4 : 6)) {
    case 0:
      return JsonValue::null();
    case 1:
      return JsonValue::boolean(rng.chance(1, 2));
    case 2: {
      const std::array<std::int64_t, 6> edges = {INT64_MIN, INT64_MIN + 1, -1, 0, 1, INT64_MAX};
      if (rng.chance(1, 2)) return JsonValue::integer(edges[static_cast<std::size_t>(rng.below(6))]);
      return JsonValue::integer(static_cast<std::int64_t>(rng.next()));
    }
    case 3: {
      const std::array<std::string, 12> pieces = {
          std::string(1, '\0'), "\x1F", "\x7F", "\"", "\\", "\n\r\t\b\f", "/", "plain",
          "\xC3\xA9", "\xE2\x80\xA8", "\xF0\x9F\x98\x80", "\xEF\xBB\xBF"};
      std::string text;
      for (std::uint64_t i = rng.below(8); i > 0; --i) text += pieces[static_cast<std::size_t>(rng.below(12))];
      return JsonValue::text(std::move(text));
    }
    case 4: {
      JsonValue::Array items;
      for (std::uint64_t i = rng.below(5); i > 0; --i) items.push_back(random_value(rng, depth + 1));
      return JsonValue::array(std::move(items));
    }
    default: {
      JsonValue out = JsonValue::object(JsonValue::Object{});
      for (std::uint64_t i = rng.below(5); i > 0; --i) {
        out.set_field("k" + std::to_string(rng.below(40)) + "\n\"", random_value(rng, depth + 1));
      }
      return out;
    }
  }
}

}  // namespace

// One message of six megabytes, well inside every limit, must not hold the reader up.
GPF_TEST(codec, an_object_at_the_element_limit_is_read_at_once) {
  const std::size_t fields = limits::kMaxJsonElements - 1;
  const std::string text = object_text(fields);
  REQUIRE(text.size() < limits::kMaxWireMessageBytes);
  auto parsed = JsonValue::parse(text);
  REQUIRE(parsed.ok());
  CHECK_EQ(parsed->size(), fields);
  CHECK_EQ(parsed->object_items().back().first, long_key(fields - 1));
}

// Control: the lookup finds what the comparison found, at every size around the change of method.
GPF_TEST(codec, a_duplicate_key_is_found_at_every_position) {
  for (std::size_t fields : {std::size_t{1}, std::size_t{31}, std::size_t{32}, std::size_t{33},
                             std::size_t{34}, std::size_t{500}}) {
    const std::string text = object_text(fields);
    REQUIRE(JsonValue::parse(text).ok());
    for (std::size_t again : {std::size_t{0}, fields / 2, fields - 1}) {
      // The second key is written with an escape: it is the same key once it is read.
      std::string repeated = text.substr(0, text.size() - 1);
      repeated += ",\"\\u006b";
      repeated += long_key(again).substr(1);
      repeated += "\":2}";
      auto parsed = JsonValue::parse(repeated);
      CHECK(!parsed.ok());
      CHECK(parsed.error.code == ErrorCode::MalformedInput);
      CHECK_EQ(parsed.error.message, std::string("duplicate json object key"));
    }
  }
}

GPF_TEST(codec, a_valid_shape_is_one_the_reader_takes) {
  // Three arrays, each inside the limit, are one document outside it.
  const JsonValue::Array third(limits::kMaxJsonElements / 3 + 1, JsonValue::integer(1));
  const JsonValue wide = JsonValue::array(
      {JsonValue::array(third), JsonValue::array(third), JsonValue::array(third)});
  CHECK(!JsonValue::parse(wide.dump()).ok());
  CHECK(!wide.has_valid_shape());

  const JsonValue twice = JsonValue::object({{"a", JsonValue::integer(1)}, {"a", JsonValue::integer(2)}});
  CHECK(!JsonValue::parse(twice.dump()).ok());
  CHECK(!twice.has_valid_shape());

  const JsonValue broken = JsonValue::array({JsonValue::text("\xC3")});
  CHECK(!JsonValue::parse(broken.dump()).ok());
  CHECK(!broken.has_valid_shape());

  const JsonValue long_name =
      JsonValue::object({{std::string(limits::kMaxJsonStringBytes + 1, 'k'), JsonValue::null()}});
  CHECK(!JsonValue::parse(long_name.dump()).ok());
  CHECK(!long_name.has_valid_shape());

  // The last values inside the limits are valid for both.
  const JsonValue full = JsonValue::array(JsonValue::Array(limits::kMaxJsonElements - 1, JsonValue::integer(1)));
  CHECK(JsonValue::parse(full.dump()).ok());
  CHECK(full.has_valid_shape());
  const JsonValue longest = JsonValue::text(std::string(limits::kMaxJsonStringBytes, 'a'));
  CHECK(JsonValue::parse(longest.dump()).ok());
  CHECK(longest.has_valid_shape());
}

// Control.
GPF_TEST(codec, what_the_writer_writes_is_read_back_the_same) {
  Rng rng(285);
  NOTE("seed 285");
  for (int i = 0; i < 4000; ++i) {
    const JsonValue value = random_value(rng, 0);
    CHECK(value.has_valid_shape());
    const std::string plain = value.dump();
    auto back = JsonValue::parse(plain);
    REQUIRE(back.ok());
    REQUIRE(back->dump() == plain);
    REQUIRE(back->dump(true) == value.dump(true));
    REQUIRE(back->type() == value.type());
  }
}

// Control.
GPF_TEST(codec, a_document_outside_the_language_is_refused) {
  const std::vector<std::string> refused = {
      "1.0", "1e3", "1E3", "-", "-01", "00", "+1", ".5", "0x1", "18446744073709551615",
      "99999999999999999999999", "-9223372036854775809", "nul", "nullx", "True", "[1,]", "[,1]",
      "{,}", "\"\\ud83d\"", "\"\\ud83dx\"", "\"\\ud83d\\u0041\"", "\"\\ude00\\ud83d\"", "\"\\u12g4\"",
      "\"\\x41\"", "\"\t\"", "\"\xED\xA0\x80\"", "\"\xF0\x80\x80\x80\"", "\xEF\xBB\xBF{}",
      std::string("{}\0", 3), std::string("\"a\0\"", 4), "{\"a\":1} x", "'a'", "{\"a\" 1}", "[1 2]",
      "// x\n1"};
  for (const std::string& text : refused) {
    auto parsed = JsonValue::parse(text);
    if (parsed.ok()) NOTE("accepted: " + escape_preview(text));
    CHECK(!parsed.ok());
  }
  auto zero = JsonValue::parse(" -0 ");
  REQUIRE(zero.ok());
  CHECK_EQ(zero->dump(), std::string("0"));
}

// Control. The references come from an independent implementation (Python hashlib).
GPF_TEST(codec, hashes_agree_over_every_block_boundary) {
  std::string bytes;
  for (unsigned i = 0; i < 320; ++i) bytes.push_back(static_cast<char>((i * 31u + 7u) & 0xFFu));
  Sha256 all;
  for (std::size_t length = 0; length <= bytes.size(); ++length) {
    const std::string_view part = std::string_view(bytes).substr(0, length);
    const Digest whole = Sha256::hash(part);
    all.update(whole.bytes.data(), whole.bytes.size());
    for (std::size_t cut = 0; cut <= length; cut += 13) {
      Sha256 pieces;
      pieces.update(part.substr(0, cut));
      pieces.update(part.substr(cut));
      CHECK(pieces.finish() == whole);
      CHECK_EQ(crc32c(bytes.data() + cut, length - cut, crc32c(bytes.data(), cut)),
               crc32c(bytes.data(), length));
    }
  }
  CHECK_EQ(all.finish().to_hex(),
           std::string("5104153ce5885b74a40aff03b3f82a2bdeacad3e0e3cf35c19baea600b8b42a5"));
  CHECK_EQ(crc32c(bytes.data(), bytes.size()), 0x1CFB6A9Au);
}
