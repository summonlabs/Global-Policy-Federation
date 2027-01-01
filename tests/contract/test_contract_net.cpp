// The promises of gpf/net.hpp: which hosts are taken, who may listen on a port, what a frame is, and
// how closing ends a wait.

#include "gpf/net.hpp"
#include "test_support.hpp"

#include <chrono>
#include <string>
#include <thread>

using namespace gpf;
using net::Socket;

namespace {

struct Pair {
  Socket near;
  Socket far;
  bool ok{false};
};

Pair connected(const std::string& host) {
  Pair pair;
  auto listener = Socket::listen(host, 0);
  if (!listener.ok()) return pair;
  auto near = Socket::connect(host, listener->local_port());
  if (!near.ok()) return pair;
  auto far = listener->accept();
  if (!far.ok()) return pair;
  pair.near = std::move(*near);
  pair.far = std::move(*far);
  pair.ok = true;
  return pair;
}

}  // namespace

GPF_TEST(net, only_localhost_and_literal_addresses_are_hosts) {
  for (const char* host : {"127.0.0.1", "0.0.0.0", "::", "::1", "localhost", "10.1.2.3", "fe80::1",
                           "::ffff:127.0.0.1"}) {
    CHECK_EQ(std::string(host) + (net::is_valid_host(host) ? " accepted" : " refused"),
             std::string(host) + " accepted");
  }
  for (const char* host : {"example.com", "coordinator", "a", "1", "127.1", "256.1.1.1", "1.2.3", "1.2.3.4.5",
                           ":::", "12345::1", "-", "_", "127.0.0.1:80", "localhost.example.com", "0x7f.1"}) {
    CHECK_EQ(std::string(host) + (net::is_valid_host(host) ? " accepted" : " refused"),
             std::string(host) + " refused");
  }
  CHECK(!net::is_valid_host(std::string("127.0.0.1\0x", 11)));
  CHECK_EQ(Socket::connect("coordinator", 1).error.code, ErrorCode::InvalidArgument);
  CHECK_EQ(Socket::listen("coordinator", 0).error.code, ErrorCode::InvalidArgument);
}

GPF_TEST(net, a_port_in_use_is_not_given_to_a_second_listener) {
  auto first = Socket::listen("127.0.0.1", 0);
  REQUIRE(first.ok());
  const std::uint16_t port = first->local_port();
  CHECK(port != 0);
  auto second = Socket::listen("127.0.0.1", port);
  CHECK(!second.ok());
  CHECK_EQ(second.error.code, ErrorCode::Unavailable);
  first->close();
  auto third = Socket::listen("127.0.0.1", port);
  CHECK(third.ok());
}

GPF_TEST(net, a_port_can_be_taken_again_right_after_a_session) {
  auto first = Socket::listen("127.0.0.1", 0);
  REQUIRE(first.ok());
  const std::uint16_t port = first->local_port();
  auto near = Socket::connect("127.0.0.1", port);
  REQUIRE(near.ok());
  auto far = first->accept();
  REQUIRE(far.ok());
  // The side of the listener closes first and keeps the port in its closing state.
  far->close();
  first->close();
  near->close();
  auto again = Socket::listen("127.0.0.1", port);
  CHECK(again.ok());
}

GPF_TEST(net, an_empty_frame_is_not_sent) {
  Pair pair = connected("127.0.0.1");
  REQUIRE(pair.ok);
  CHECK_EQ(pair.near.send_frame("").error.code, ErrorCode::InvalidArgument);
  REQUIRE(pair.near.send_frame("x").ok());
  auto frame = pair.far.receive_frame(16);
  REQUIRE(frame.ok());
  CHECK_EQ(*frame, std::string("x"));
}

GPF_TEST(net, a_frame_above_the_bound_closes_the_connection) {
  Pair pair = connected("127.0.0.1");
  REQUIRE(pair.ok);
  REQUIRE(pair.near.send_frame(std::string(17, 'y')).ok());
  CHECK_EQ(pair.far.receive_frame(16).error.code, ErrorCode::TooLarge);
  CHECK(!pair.far.is_open());
  CHECK_EQ(pair.far.receive_frame(16).error.code, ErrorCode::NotConnected);
}

GPF_TEST(net, a_peer_over_ipv6_has_a_port) {
  Pair pair = connected("::1");
  if (!pair.ok) {
    NOTE("no IPv6 loopback here");
    return;
  }
  CHECK_EQ(pair.far.peer_address(), std::string("::1"));
  CHECK_EQ(pair.far.peer_port(), pair.near.local_port());
  CHECK_EQ(pair.near.peer_port(), pair.far.local_port());
  CHECK(pair.near.peer_port() != 0);
}

GPF_TEST(net, closing_the_listener_ends_an_accept_that_waits) {
  auto listener = Socket::listen("127.0.0.1", 0);
  REQUIRE(listener.ok());
  bool accepted = true;
  std::thread waiting([&] { accepted = listener->accept().ok(); });
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  listener->close();
  waiting.join();
  CHECK(!accepted);
  CHECK_EQ(listener->accept().error.code, ErrorCode::InvalidState);
}
