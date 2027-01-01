// What base.hpp promises: counters that end where their records end, device names, the retry
// classification, stable error names, the calendar and the identities.

#include "fixtures.hpp"
#include "test_support.hpp"

#include "gpf/base.hpp"
#include "gpf/codec.hpp"
#include "gpf/policy.hpp"

#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

using namespace gpf;
using namespace gpf_test;

// Every record and message carries a counter as a JSON integer, and every reader takes
// 0 to INT64_MAX. The counter after that one would be written as a negative number.
GPF_TEST(base, counters_stop_where_the_records_end) {
  const std::uint64_t last = static_cast<std::uint64_t>(INT64_MAX);

  auto generation = Generation{last - 1}.next();
  REQUIRE(generation.ok());
  CHECK_EQ(generation->value, last);
  auto sequence = SequenceNumber{last - 1}.next();
  REQUIRE(sequence.ok());
  CHECK_EQ(sequence->value, last);
  auto epoch = Epoch{last - 1}.next();
  REQUIRE(epoch.ok());
  CHECK_EQ(epoch->value, last);

  auto generation_after = Generation{last}.next();
  CHECK(!generation_after.ok());
  CHECK(generation_after.error.code == ErrorCode::Overflow);
  auto sequence_after = SequenceNumber{last}.next();
  CHECK(!sequence_after.ok());
  CHECK(sequence_after.error.code == ErrorCode::Overflow);
  auto epoch_after = Epoch{last}.next();
  CHECK(!epoch_after.ok());
  CHECK(epoch_after.error.code == ErrorCode::Overflow);
}

GPF_TEST(base, a_bundle_with_the_last_generation_is_read_back) {
  IdGenerator ids(285);
  const FederationId federation = make_federation(ids);
  const MemberId issuer = make_member(ids);
  const Generation last{limits::kMaxGenerationValue};
  PolicyBundle bundle = make_bundle(ids, federation, issuer, last,
                                    {make_rule(ids, "power", "max_kw", int_value(90))}, at(kDay));
  const Status sealed = seal_bundle(bundle);
  REQUIRE(sealed.ok());
  auto document = JsonValue::parse(bundle_to_json(bundle).dump(true));
  REQUIRE(document.ok());
  auto restored = bundle_from_json(*document);
  REQUIRE(restored.ok());
  CHECK_EQ(restored->global_generation.value, last.value);
  CHECK(verify_bundle(*restored).ok());
}

GPF_TEST(base, every_windows_device_name_is_unsafe) {
  const std::vector<std::string> devices = {
      "con .txt", "NUL  .log", "aux .", "COM\xC2\xB9", "com\xC2\xB2.dat", "Com\xC2\xB3 .dat",
      "LPT\xC2\xB9.log", "lpt\xC2\xB2", "LPT\xC2\xB3", "CONIN$", "conout$", "ConOut$.txt"};
  for (const std::string& name : devices) {
    if (is_safe_filename_component(name)) NOTE("accepted: " + escape_preview(name));
    CHECK(!is_safe_filename_component(name));
  }
  const std::vector<std::string> ordinary = {
      "com0",    "com10",     "console",    "conin",  "nul-1", "a con.txt", "wal-0000000001.log",
      "lpt.log", "auxiliary", "com\xC2\xB5", "prn_1", "conin$1"};
  for (const std::string& name : ordinary) {
    if (!is_safe_filename_component(name)) NOTE("refused: " + escape_preview(name));
    CHECK(is_safe_filename_component(name));
  }
}

// "True when the condition is a caller error that retrying identically cannot fix."
GPF_TEST(base, a_condition_that_can_clear_is_not_permanent) {
  for (ErrorCode code : {ErrorCode::Unavailable, ErrorCode::Busy, ErrorCode::NotConnected,
                         ErrorCode::Partitioned, ErrorCode::NotYetValid, ErrorCode::IoError,
                         ErrorCode::DiskFull, ErrorCode::Cancelled, ErrorCode::Indeterminate}) {
    if (error_code_is_permanent(code)) NOTE(std::string("permanent: ") + error_code_name(code));
    CHECK(!error_code_is_permanent(code));
  }
  for (ErrorCode code : {ErrorCode::InvalidArgument, ErrorCode::MalformedInput, ErrorCode::TooLarge,
                         ErrorCode::Forbidden, ErrorCode::OverrideProhibited, ErrorCode::Revoked,
                         ErrorCode::Expired, ErrorCode::Fenced, ErrorCode::EpochFenced}) {
    CHECK(error_code_is_permanent(code));
  }
}

// Control.
GPF_TEST(base, every_error_code_has_its_own_name) {
  std::set<std::string> names;
  const unsigned last = static_cast<unsigned>(ErrorCode::Internal);
  for (unsigned i = 0; i <= last; ++i) {
    const std::string name = error_code_name(static_cast<ErrorCode>(i));
    CHECK(name != "unknown-error-code");
    CHECK(names.insert(name).second);
  }
  CHECK_EQ(std::string(error_code_name(static_cast<ErrorCode>(last + 1))),
           std::string("unknown-error-code"));
}

// Control here; the first instant of the range needs the undefined-behaviour sanitizer to fail.
GPF_TEST(base, a_timestamp_keeps_its_instant_as_text) {
  auto first = Timestamp::parse_iso8601("0000-01-01T00:00:00.000Z");
  auto last = Timestamp::parse_iso8601("9999-12-31T23:59:59.999Z");
  REQUIRE(first.ok());
  REQUIRE(last.ok());
  Rng rng(285);
  const std::uint64_t span = static_cast<std::uint64_t>(last->ms - first->ms);
  for (int i = 0; i < 20000; ++i) {
    const Timestamp instant{first->ms + static_cast<std::int64_t>(rng.below(span + 1))};
    auto back = Timestamp::parse_iso8601(instant.to_iso8601());
    REQUIRE(back.ok());
    REQUIRE(back->ms == instant.ms);
  }
  for (const char* text : {"0000-02-29T00:00:00.000Z", "1600-02-29T12:00:00.001Z",
                           "1969-12-31T23:59:59.999Z", "2000-02-29T23:59:59.999Z"}) {
    auto instant = Timestamp::parse_iso8601(text);
    REQUIRE(instant.ok());
    CHECK_EQ(instant->to_iso8601(), std::string(text));
  }
  for (const char* text : {"1900-02-29T00:00:00Z", "2100-02-29T00:00:00Z", "2024-04-31T00:00:00Z",
                           "2024-06-30T23:59:60Z", "2024-01-01T00:60:00Z", "2024-01-00T00:00:00Z",
                           "-001-01-01T00:00:00Z", "2024-01-01T00:00:00+Z"}) {
    CHECK(!Timestamp::parse_iso8601(text).ok());
  }
  CHECK_EQ(Timestamp{INT64_MIN}.to_iso8601(), std::string("-292275055-05-16T16:47:04.192Z"));
  CHECK_EQ(Timestamp{INT64_MAX}.to_iso8601(), std::string("292278994-08-17T07:12:55.807Z"));
}

// Control.
GPF_TEST(base, an_identity_is_read_only_in_its_own_form) {
  IdGenerator ids(7);
  std::map<RuleId, int> by_id;
  for (int i = 0; i < 2000; ++i) {
    RuleId id;
    id.value = ids.next();
    auto back = RuleId::parse(id.to_string());
    REQUIRE(back.ok());
    CHECK(by_id.emplace(*back, i).second);
    CHECK_EQ(by_id.at(id), i);
  }
  const std::string text = by_id.begin()->first.to_string();
  CHECK(!RuleId::parse(text.substr(1)).ok());
  CHECK(!RuleId::parse(text + "0").ok());
  CHECK(!RuleId::parse("RULE-" + text.substr(5)).ok());
  CHECK(!RuleId::parse(text.substr(0, text.size() - 1) + "g").ok());
  CHECK(!RuleId::parse(text.substr(0, text.size() - 1) + std::string(1, '\0')).ok());
  CHECK(!PolicyBundleId::parse(text).ok());
}
