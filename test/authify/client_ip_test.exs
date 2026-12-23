defmodule Authify.ClientIPTest do
  # async: false — some tests modify the global :trusted_proxies application
  # config to exercise the configured path.
  use ExUnit.Case, async: false

  alias Authify.ClientIP

  import Plug.Conn, only: [prepend_req_headers: 2, put_req_header: 3]
  import Plug.Test, only: [conn: 2]

  defp conn_with(remote_ip, xff \\ nil) do
    conn = conn(:get, "/")
    conn = %{conn | remote_ip: remote_ip}

    case xff do
      nil ->
        conn

      value when is_binary(value) ->
        put_req_header(conn, "x-forwarded-for", value)

      values when is_list(values) ->
        values
        |> Enum.reverse()
        |> Enum.reduce(conn, fn value, acc ->
          prepend_req_headers(acc, [{"x-forwarded-for", value}])
        end)
    end
  end

  describe "direct connections and untrusted peers" do
    test "uses the peer address when no forwarding header is present" do
      conn = conn_with({203, 0, 113, 10})
      assert ClientIP.get_client_ip(conn) == "203.0.113.10"
    end

    test "ignores spoofed X-Forwarded-For from an untrusted peer" do
      conn = conn_with({203, 0, 113, 10}, "198.51.100.1")
      assert ClientIP.get_client_ip(conn) == "203.0.113.10"
    end

    test "ignores X-Forwarded-For that names a trusted proxy when the peer is untrusted" do
      conn = conn_with({203, 0, 113, 10}, "10.0.0.5, 127.0.0.1")

      assert ClientIP.get_client_ip(conn, trusted_proxies: ["10.0.0.0/8"]) ==
               "203.0.113.10"
    end

    test "trusts RFC1918 and loopback proxies by default" do
      assert ClientIP.default_trusted_proxies() == [
               "10.0.0.0/8",
               "172.16.0.0/12",
               "192.168.0.0/16",
               "127.0.0.0/8",
               "::1/128"
             ]

      assert Application.get_env(:authify, :trusted_proxies) ==
               ClientIP.parse_trusted_proxies(ClientIP.default_trusted_proxies())

      for peer <- [
            {10, 1, 2, 3},
            {172, 16, 4, 5},
            {192, 168, 6, 7},
            {127, 0, 0, 1},
            {0, 0, 0, 0, 0, 0, 0, 1}
          ] do
        assert ClientIP.get_client_ip(conn_with(peer, "198.51.100.7")) ==
                 "198.51.100.7"
      end
    end

    test "ignores X-Forwarded-For from untrusted peers by default" do
      conn = conn_with({203, 0, 113, 10}, "198.51.100.1")
      assert ClientIP.get_client_ip(conn) == "203.0.113.10"
    end

    test "formats IPv6 peer addresses in canonical form" do
      conn = conn_with({0x2001, 0x0DB8, 0, 0, 0, 0, 0, 1})
      assert ClientIP.get_client_ip(conn) == "2001:db8::1"
    end

    test "uses the peer address for malformed headers from untrusted peers" do
      conn = conn_with({203, 0, 113, 10}, "not-an-ip")
      assert ClientIP.get_client_ip(conn, trusted_proxies: ["10.0.0.0/8"]) == "203.0.113.10"
    end
  end

  describe "trusted proxies" do
    test "uses the forwarded IP when the exact peer is a trusted proxy" do
      conn = conn_with({10, 0, 0, 1}, "198.51.100.7")

      assert ClientIP.get_client_ip(conn, trusted_proxies: ["10.0.0.1"]) ==
               "198.51.100.7"
    end

    test "uses the forwarded IP when the peer matches a trusted CIDR" do
      conn = conn_with({10, 20, 30, 40}, "198.51.100.7")

      assert ClientIP.get_client_ip(conn, trusted_proxies: ["10.0.0.0/8"]) ==
               "198.51.100.7"
    end

    test "handles a multi-hop chain by skipping trusted proxies from the right" do
      conn =
        conn_with(
          {10, 0, 0, 3},
          "198.51.100.7, 10.0.0.2, 10.0.0.1"
        )

      assert ClientIP.get_client_ip(conn, trusted_proxies: ["10.0.0.0/8"]) ==
               "198.51.100.7"
    end

    test "stops at the rightmost untrusted hop and ignores client-supplied entries to its left" do
      conn =
        conn_with(
          {10, 0, 0, 3},
          "198.51.100.7, 203.0.113.5, 10.0.0.2"
        )

      assert ClientIP.get_client_ip(conn, trusted_proxies: ["10.0.0.0/8"]) ==
               "203.0.113.5"
    end

    test "combines repeated X-Forwarded-For headers before walking right to left" do
      conn = conn_with({10, 0, 0, 2}, ["198.51.100.7", "10.0.0.1"])

      assert ClientIP.get_client_ip(conn, trusted_proxies: ["10.0.0.0/8"]) ==
               "198.51.100.7"
    end

    test "returns the leftmost trusted hop when every forwarded entry is trusted" do
      conn = conn_with({10, 0, 0, 3}, "10.0.0.1, 10.0.0.2")

      assert ClientIP.get_client_ip(conn, trusted_proxies: ["10.0.0.0/8"]) ==
               "10.0.0.1"
    end

    test "accepts IPv6 trusted proxies and forwarded IPv6 clients" do
      conn = conn_with({0, 0, 0, 0, 0, 0, 0, 1}, "2001:db8::1")

      assert ClientIP.get_client_ip(conn, trusted_proxies: ["::1"]) ==
               "2001:db8::1"
    end

    test "supports IPv6 CIDR trusted proxies" do
      conn = conn_with({0xFD12, 0, 0, 0, 0, 0, 0, 1}, "2001:db8::1")

      assert ClientIP.get_client_ip(conn, trusted_proxies: ["fd00::/8"]) ==
               "2001:db8::1"
    end

    test "normalizes IPv4-mapped IPv6 peer and forwarded addresses to IPv4" do
      mapped_peer = {0, 0, 0, 0, 0, 0xFFFF, 0x7F00, 0x0001}
      conn = conn_with(mapped_peer, "::ffff:203.0.113.5")

      assert ClientIP.get_client_ip(conn, trusted_proxies: ["127.0.0.1"]) ==
               "203.0.113.5"
    end

    test "matches normalized IPv4-mapped IPv6 CIDR entries with prefix >= 96" do
      conn = conn_with({10, 1, 2, 3}, "198.51.100.7")

      assert ClientIP.get_client_ip(conn, trusted_proxies: ["::ffff:10.0.0.0/104"]) ==
               "198.51.100.7"
    end

    test "does not match a peer outside a trusted CIDR" do
      conn = conn_with({11, 0, 0, 1}, "198.51.100.7")

      assert ClientIP.get_client_ip(conn, trusted_proxies: ["10.0.0.0/8"]) ==
               "11.0.0.1"
    end

    test "does not match IPv4 peers against IPv6 CIDRs or vice versa" do
      conn = conn_with({10, 0, 0, 1}, "198.51.100.7")

      assert ClientIP.get_client_ip(conn, trusted_proxies: ["fd00::/8"]) ==
               "10.0.0.1"
    end
  end

  describe "malformed forwarding headers" do
    test "empty header falls back to the peer address" do
      conn = conn_with({10, 0, 0, 1}, "")

      assert ClientIP.get_client_ip(conn, trusted_proxies: ["10.0.0.0/8"]) ==
               "10.0.0.1"
    end

    test "whitespace-only header falls back to the peer address" do
      conn = conn_with({10, 0, 0, 1}, "   ")

      assert ClientIP.get_client_ip(conn, trusted_proxies: ["10.0.0.0/8"]) ==
               "10.0.0.1"
    end

    test "invalid rightmost entry falls back to the peer, not a leftmost spoofed entry" do
      conn = conn_with({10, 0, 0, 1}, "198.51.100.7, not-an-ip")

      assert ClientIP.get_client_ip(conn, trusted_proxies: ["10.0.0.0/8"]) ==
               "10.0.0.1"
    end

    test "invalid entry after a trusted hop returns the last validated hop" do
      conn = conn_with({10, 0, 0, 1}, "198.51.100.7, garbage, 10.0.0.2")

      assert ClientIP.get_client_ip(conn, trusted_proxies: ["10.0.0.0/8"]) ==
               "10.0.0.2"
    end

    test "trailing comma is treated as malformed and falls back safely" do
      conn = conn_with({10, 0, 0, 1}, "198.51.100.7,")

      assert ClientIP.get_client_ip(conn, trusted_proxies: ["10.0.0.0/8"]) ==
               "10.0.0.1"
    end

    test "entries with ports or bracketed IPv6 are rejected as malformed" do
      for bad_header <- ["198.51.100.7:1234", "[2001:db8::1]"] do
        conn = conn_with({10, 0, 0, 1}, bad_header)

        assert ClientIP.get_client_ip(conn, trusted_proxies: ["10.0.0.0/8"]) ==
                 "10.0.0.1"
      end
    end

    test "entries outside valid IPv4 ranges are rejected" do
      conn = conn_with({10, 0, 0, 1}, "999.1.1.1")

      assert ClientIP.get_client_ip(conn, trusted_proxies: ["10.0.0.0/8"]) ==
               "10.0.0.1"
    end

    test "non-canonical octal IPv4 literals are rejected" do
      conn = conn_with({10, 0, 0, 1}, "010.1.1.1")

      assert ClientIP.get_client_ip(conn, trusted_proxies: ["10.0.0.0/8"]) ==
               "10.0.0.1"
    end
  end

  describe "configuration parsing" do
    test "parses a comma-separated string list of IPs and CIDRs" do
      assert ClientIP.parse_trusted_proxies(" 127.0.0.1 , 10.0.0.0/8, ::1/128 , fd00::/8 ") ==
               [
                 {{127, 0, 0, 1}, 32},
                 {{10, 0, 0, 0}, 8},
                 {{0, 0, 0, 0, 0, 0, 0, 1}, 128},
                 {{0xFD00, 0, 0, 0, 0, 0, 0, 0}, 8}
               ]
    end

    test "treats an empty string as no trusted proxies" do
      assert ClientIP.parse_trusted_proxies("") == []
      assert ClientIP.parse_trusted_proxies(" , ") == []
      assert ClientIP.parse_trusted_proxies(nil) == []
    end

    test "accepts lists of strings and parsed tuples" do
      assert ClientIP.parse_trusted_proxies([
               "10.0.0.0/8",
               {127, 0, 0, 1},
               {{192, 168, 1, 0}, 24}
             ]) == [
               {{10, 0, 0, 0}, 8},
               {{127, 0, 0, 1}, 32},
               {{192, 168, 1, 0}, 24}
             ]
    end

    test "rejects malformed entries" do
      for bad <- [
            "999.1.1.1",
            "010.1.1.1",
            "10.0.0.0/33",
            "fd00::/129",
            "10.0.0.0/-1",
            "10.0.0.0/abc",
            "not-an-ip",
            "10.0.0.0/8/8",
            "::ffff:0:0/80"
          ] do
        assert_raise ArgumentError, fn -> ClientIP.parse_trusted_proxies(bad) end
      end
    end

    test "raises an explicit boot error for invalid TRUSTED_PROXIES values" do
      error =
        assert_raise ArgumentError, fn ->
          ClientIP.parse_env_trusted_proxies("127.0.0.1,not-an-ip")
        end

      assert error.message =~ "cannot start: TRUSTED_PROXIES"
      assert error.message =~ "not-an-ip"
    end

    test "raises an explicit boot error for invalid application config values" do
      error =
        assert_raise ArgumentError, fn ->
          ClientIP.parse_boot_trusted_proxies(["127.0.0.1", "bad-cidr"], ":trusted_proxies")
        end

      assert error.message =~ "cannot start: :trusted_proxies"
      assert error.message =~ "bad-cidr"
    end

    test "accepts already-parsed CIDR tuples without reparsing" do
      conn = conn_with({10, 1, 2, 3}, "198.51.100.7")

      assert ClientIP.get_client_ip(conn, trusted_proxies: [{{10, 0, 0, 0}, 8}]) ==
               "198.51.100.7"
    end

    test "uses the configured application environment and invalidates cached config" do
      original = Application.get_env(:authify, :trusted_proxies)
      Application.put_env(:authify, :trusted_proxies, ["10.0.0.0/8"])

      on_exit(fn ->
        if original == nil do
          Application.delete_env(:authify, :trusted_proxies)
        else
          Application.put_env(:authify, :trusted_proxies, original)
        end
      end)

      proxied_conn = conn_with({10, 1, 2, 3}, "198.51.100.7")
      assert ClientIP.get_client_ip(proxied_conn) == "198.51.100.7"

      # Changing config (as tests do via Application.put_env) must not return
      # a stale cached proxy list.
      Application.put_env(:authify, :trusted_proxies, [])

      untrusted = conn_with({203, 0, 113, 10}, "198.51.100.7")
      assert ClientIP.get_client_ip(proxied_conn) == "10.1.2.3"
      assert ClientIP.get_client_ip(untrusted) == "203.0.113.10"

      Application.put_env(:authify, :trusted_proxies, "10.0.0.0/8")
      assert ClientIP.get_client_ip(proxied_conn) == "198.51.100.7"
    end
  end
end
