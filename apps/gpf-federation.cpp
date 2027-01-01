// gpf-federation — the federation coordinator process.
//
// Loads a declarative plan, commits delegated authority, the capability catalog and the published
// policy durably, then serves site sessions. Every published bundle is authorized before it is
// committed, and its generation is assigned by the coordinator rather than accepted from a file.

#include "cli.hpp"
#include "gpf/plan.hpp"
#include "gpf/platform.hpp"
#include "gpf/runtime.hpp"

#include <cstdint>
#include <exception>
#include <filesystem>
#include <iostream>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace gpf;

int fail(const std::string& message, int code = 1) {
  std::cerr << "gpf-federation: " << message << "\n";
  return code;
}

int usage(int code) {
  if (!cli::print_text(
          "gpf-federation — Global Policy Federation coordinator\n"
          "\n"
          "usage:\n"
          "  gpf-federation serve --plan FILE --store DIR [--port N] [--bind ADDR] [--sessions N]\n"
          "                      [--seed N] [--out FILE]\n")) {
    return fail("cannot write to standard output");
  }
  return code;
}

// Publishes a plan bundle under the issuer's delegated authority. Rejections are reported, never
// silently skipped: an unauthorized publication is an error, not a warning.
Status publish_plan_bundle(FederationRuntime& runtime, const PolicyBundle& bundle, Timestamp now,
                           std::size_t* rejected) {
  std::string reason;
  PolicyBundle prepared = bundle;
  const Status status = runtime.publish_bundle(std::move(prepared), now, &reason);
  if (!status.ok()) {
    ++(*rejected);
    std::cerr << "gpf-federation: publication of " << bundle.id.to_string() << " refused (" << reason
              << "): " << status.error.to_string() << "\n";
    return status;
  }
  return Status::success();
}

int run(const std::vector<std::string>& arguments) {
  if (arguments.size() < 2) return usage(2);
  const std::string& command = arguments[1];
  if (command == "help" || command == "--help") return usage(0);
  if (command != "serve") return usage(2);
  cli::CommandLine line = cli::parse_command_line(arguments, 2,
                                                  {{"plan", true},
                                                   {"store", true},
                                                   {"port", true},
                                                   {"bind", true},
                                                   {"sessions", true},
                                                   {"seed", true},
                                                   {"out", true}});
  std::uint64_t port = 0;
  std::uint64_t sessions = 1;
  std::uint64_t seed = 1;
  cli::read_number(line, "port", 0, 65535, port);
  cli::read_number(line, "sessions", 1, UINT64_MAX, sessions);
  cli::read_number(line, "seed", 0, UINT64_MAX, seed);
  if (!line.problem.empty()) return fail(line.problem);
  if (!line.has("plan") || !line.has("store")) return fail("serve needs --plan FILE and --store DIR");
  const std::filesystem::path plan_path = cli::path_of(line.text("plan"));
  const std::filesystem::path store_path = cli::path_of(line.text("store"));
  const std::filesystem::path out_path =
      line.has("out") ? cli::path_of(line.text("out")) : std::filesystem::path();
  if (!out_path.empty() && cli::same_file(out_path, plan_path)) return fail("--out names the plan itself");
  if (!out_path.empty() && cli::is_store_file(store_path, out_path)) {
    return fail("--out names a file of the store itself");
  }
  auto plan = load_plan(plan_path);
  if (!plan) return fail("cannot load plan: " + plan.error.to_string());

  FederationConfig config;
  config.federation = plan->federation;
  config.root_member = plan->root_member;
  config.coordinator_site = plan->coordinator_site;
  config.store_directory = store_path;
  if (line.has("bind")) config.bind_address = line.text("bind");
  config.port = static_cast<std::uint16_t>(port);
  config.id_seed = seed;

  auto runtime = FederationRuntime::open(config);
  if (!runtime) return fail("cannot open the coordinator: " + runtime.error.to_string());

  const Timestamp now{platform::system_now_millis()};
  const Status membership_status = (*runtime)->set_membership(plan->membership);
  if (!membership_status.ok()) return fail("cannot set membership: " + membership_status.error.to_string());
  const Status catalog_status = (*runtime)->set_catalog(plan->catalog, now);
  if (!catalog_status.ok()) return fail("cannot set catalog: " + catalog_status.error.to_string());

  for (const AuthorityGrant& grant : plan->grants) {
    const Status status = grant.parent.is_nil()
                              ? (*runtime)->add_root_grant(grant, now)
                              : (*runtime)->add_grant(grant, now, &plan->membership);
    if (!status.ok()) {
      return fail("cannot commit grant " + grant.id.to_string() + ": " + status.error.to_string(), 3);
    }
  }

  std::size_t rejected_publications = 0;
  for (const PolicyBundle& bundle : plan->bundles) {
    const Status status = publish_plan_bundle(**runtime, bundle, now, &rejected_publications);
    if (!status.ok()) {
      return fail("publication failed: " + status.error.to_string(), 3);
    }
  }
  for (const RevocationRecord& revocation : plan->revocations) {
    const Status status = (*runtime)->revoke(revocation, now, &plan->membership);
    if (!status.ok()) return fail("cannot commit revocation: " + status.error.to_string(), 3);
  }

  // Readiness is announced on stdout so a supervisor knows the exact port without guessing.
  // A supervisor that cannot be told would wait forever, so that is a failure of this process.
  const std::string readiness =
      JsonValue::object({
                   {"event", JsonValue::text("listening")},
                   {"port", JsonValue::integer((*runtime)->port())},
                   {"bind", JsonValue::text(config.bind_address)},
                   {"published_bundles",
                    JsonValue::integer(static_cast<std::int64_t>((*runtime)->status().published_bundles))},
                   {"rejected_publications",
                    JsonValue::integer(static_cast<std::int64_t>(rejected_publications))},
               }).dump(true) + "\n";
  if (!cli::print_text(readiness)) return fail("cannot announce readiness on standard output");

  for (std::uint64_t i = 0; i < sessions; ++i) {
    const std::size_t served = (*runtime)->status().sessions;
    const Status status = (*runtime)->serve_once(Timestamp{platform::system_now_millis()});
    if (!status.ok()) {
      if (status.error.code == ErrorCode::Cancelled) break;
      std::cerr << "gpf-federation: session failed: " << status.error.to_string() << "\n";
      // A session one peer broke is over for that peer only; the remaining budget belongs to the
      // other sites. A listener that accepts nobody any more and a store another coordinator has
      // taken over end the service early.
      if (status.error.code == ErrorCode::Fenced || (*runtime)->status().sessions == served) break;
    }
  }

  const FederationStatus status = (*runtime)->status();
  JsonValue summary = JsonValue::object({
      {"event", JsonValue::text("summary")},
      {"sessions", JsonValue::integer(static_cast<std::int64_t>(status.sessions))},
      {"published_bundles", JsonValue::integer(static_cast<std::int64_t>(status.published_bundles))},
      {"rejected_publications", JsonValue::integer(static_cast<std::int64_t>(rejected_publications))},
      {"global_generation", JsonValue::integer(static_cast<std::int64_t>(status.global_generation.value))},
      {"grants", JsonValue::integer(static_cast<std::int64_t>(status.grants))},
      {"revocations", JsonValue::integer(static_cast<std::int64_t>(status.revocations))},
      {"collected_receipts", JsonValue::integer(static_cast<std::int64_t>(status.collected_receipts))},
      {"rejected_receipts", JsonValue::integer(static_cast<std::int64_t>(status.rejected_receipts))},
      {"catalog_generation", JsonValue::integer(static_cast<std::int64_t>(status.catalog_generation))},
  });
  const std::string serialized = summary.dump(true) + "\n";
  if (!out_path.empty()) {
    const Status written = platform::write_file_atomic(out_path, serialized);
    if (!written.ok()) return fail("cannot write summary: " + written.error.to_string());
  }
  if (!cli::print_text(serialized)) return fail("cannot write the summary to standard output");
  const Status shutdown_status = (*runtime)->shutdown();
  if (!shutdown_status.ok()) return fail("shutdown failed: " + shutdown_status.error.to_string());
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  try {
    net::ensure_initialized();
    return run(cli::arguments_of(argc, argv));
  } catch (const std::exception& error) {
    return fail(std::string("unexpected failure: ") + error.what());
  }
}
