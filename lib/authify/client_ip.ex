defmodule Authify.ClientIP do
  @moduledoc """
  Resolves the client IP address for a connection, safely handling
  `X-Forwarded-For` headers.

  `X-Forwarded-For` is only honored when the immediate TCP peer
  (`conn.remote_ip`) is in the configured trusted proxy list. The forwarded
  chain is parsed from right to left, skipping trusted proxies, so entries
  supplied by the client cannot be used to spoof the resolved address.
  Connections from untrusted peers always use the peer address and ignore any
  forwarding headers.

  Malformed forwarding entries stop the right-to-left walk and return the
  last validated hop (or the peer address), never an attacker-controlled
  entry further to the left.

  ## Configuration

  Configure a comma-separated list of IP addresses and/or CIDR ranges via the
  application config `:trusted_proxies` or the `TRUSTED_PROXIES` environment
  variable:

      config :authify, :trusted_proxies, ["127.0.0.1", "10.0.0.0/8", "::1"]

      TRUSTED_PROXIES="127.0.0.1,10.0.0.0/8,fd00::/8"

  The default trusts RFC1918 private ranges plus loopback (`10.0.0.0/8`,
  `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`, `::1/128`) so typical
  internal reverse proxies, Kubernetes ingresses, and same-host proxies such
  as nginx work out of the box. For hardened deployments, narrow the list to
  the exact proxy IPs/CIDRs or set it to `[]` to ignore `X-Forwarded-For`
  entirely. Only list proxies that connect directly to Authify; never list
  broad public ranges.
  """

  import Bitwise

  @default_trusted_proxies [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "::1/128"
  ]

  @type ip_address :: :inet.ip_address()
  @type cidr :: {ip_address(), non_neg_integer()}

  @doc """
  Returns the default trusted proxy CIDR list (RFC1918 private ranges).
  """
  @spec default_trusted_proxies() :: [String.t()]
  def default_trusted_proxies, do: @default_trusted_proxies

  @doc """
  Returns the client IP address for the connection as a string.

  Options:

  - `:trusted_proxies` - override the configured trusted proxy list. Accepts a
    comma-separated string or a list of IP/CIDR entries (strings or parsed
    tuples). Primarily useful for tests.
  """
  @spec get_client_ip(Plug.Conn.t(), keyword()) :: String.t()
  def get_client_ip(conn, opts \\ []) do
    trusted_proxies =
      case Keyword.fetch(opts, :trusted_proxies) do
        {:ok, value} -> parse_trusted_proxies(value)
        :error -> configured_trusted_proxies()
      end

    peer_ip = normalize_ip(conn.remote_ip)

    if trusted_proxy?(peer_ip, trusted_proxies) do
      resolve_forwarded_ip(conn, peer_ip, trusted_proxies)
    else
      peer_ip
    end
    |> format_ip()
  end

  @doc """
  Parses a trusted proxy configuration into a list of `{ip, prefix_length}`
  CIDR tuples.

  Accepts a comma-separated string or a list containing strings and/or parsed
  IP or CIDR tuples. Raises `ArgumentError` for malformed entries so operators
  do not silently end up with a misconfigured trust list.
  """
  @spec parse_trusted_proxies(String.t() | [String.t() | ip_address() | cidr()] | nil) :: [
          cidr()
        ]
  def parse_trusted_proxies(nil), do: []

  def parse_trusted_proxies(value) when is_binary(value) do
    value
    |> String.split(",")
    |> Enum.map(&String.trim/1)
    |> Enum.reject(&(&1 == ""))
    |> Enum.map(&parse_proxy_entry!/1)
  end

  def parse_trusted_proxies(value) when is_list(value) do
    Enum.flat_map(value, fn
      entry when is_binary(entry) -> parse_trusted_proxies(entry)
      entry -> [parse_proxy_entry!(entry)]
    end)
  end

  def parse_trusted_proxies(other) do
    raise ArgumentError,
          "invalid trusted proxy configuration: #{inspect(other)}"
  end

  @doc """
  Parses a single IP address string into a normalized `:inet.ip_address()`.
  """
  @spec parse_ip(String.t()) :: {:ok, ip_address()} | :error
  def parse_ip(ip) when is_binary(ip) do
    case :inet.parse_strict_address(String.to_charlist(String.trim(ip))) do
      {:ok, address} -> {:ok, normalize_ip(address)}
      {:error, _reason} -> :error
    end
  end

  @doc """
  Parses the `TRUSTED_PROXIES` environment value, raising an explicit startup
  error when it contains malformed entries.
  """
  @spec parse_env_trusted_proxies(String.t()) :: [cidr()]
  def parse_env_trusted_proxies(value) when is_binary(value) do
    parse_boot_trusted_proxies(value, "TRUSTED_PROXIES")
  end

  @doc """
  Parses trusted proxy configuration at application boot, raising an explicit
  startup error naming the configuration source when entries are malformed.
  """
  @spec parse_boot_trusted_proxies(String.t() | [String.t() | ip_address() | cidr()], String.t()) ::
          [cidr()]
  def parse_boot_trusted_proxies(value, source) do
    parse_trusted_proxies(value)
  rescue
    error in ArgumentError ->
      reraise ArgumentError,
              """
              cannot start: #{source} is not a valid list of IP addresses/CIDR ranges.

              #{Exception.message(error)}

              #{source} must be a comma-separated list or Elixir list of IPv4/IPv6
              addresses or CIDR ranges, for example: 127.0.0.1,10.0.0.0/8,fd00::/8
              """,
              __STACKTRACE__
  end

  defp configured_trusted_proxies do
    configured =
      Application.get_env(:authify, :trusted_proxies, @default_trusted_proxies)

    cache_key = {__MODULE__, :trusted_proxies}

    case :persistent_term.get(cache_key, nil) do
      {^configured, parsed} ->
        parsed

      _stale_or_missing ->
        parsed = parse_trusted_proxies(configured)
        :persistent_term.put(cache_key, {configured, parsed})
        parsed
    end
  end

  defp resolve_forwarded_ip(conn, peer_ip, trusted_proxies) do
    conn
    |> Plug.Conn.get_req_header("x-forwarded-for")
    |> Enum.flat_map(&String.split(&1, ","))
    |> Enum.reverse()
    |> Enum.reduce_while(peer_ip, fn entry, last_valid_ip ->
      case parse_ip(entry) do
        {:ok, ip} ->
          if trusted_proxy?(ip, trusted_proxies) do
            {:cont, ip}
          else
            {:halt, ip}
          end

        :error ->
          {:halt, last_valid_ip}
      end
    end)
  end

  defp trusted_proxy?(ip, trusted_proxies) do
    Enum.any?(trusted_proxies, fn {network, prefix} ->
      in_cidr?(ip, network, prefix)
    end)
  end

  defp in_cidr?(ip, network, prefix) do
    tuple_size(ip) == tuple_size(network) and
      prefix_match?(ip_to_integer(ip), ip_to_integer(network), prefix, address_bits(ip))
  end

  defp prefix_match?(ip, network, prefix, bits) do
    shift = bits - prefix
    bsr(ip, shift) == bsr(network, shift)
  end

  defp ip_to_integer({a, b, c, d}) do
    bsl(a, 24) + bsl(b, 16) + bsl(c, 8) + d
  end

  defp ip_to_integer({a, b, c, d, e, f, g, h}) do
    Enum.reduce([a, b, c, d, e, f, g, h], 0, fn segment, acc ->
      bsl(acc, 16) + segment
    end)
  end

  defp address_bits(ip), do: if(tuple_size(ip) == 4, do: 32, else: 128)

  # Normalize IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) to IPv4 so they match
  # IPv4 trusted-proxy entries and share rate-limit buckets with IPv4 clients.
  defp normalize_ip({0, 0, 0, 0, 0, 0xFFFF, high, low}) do
    {bsr(high, 8), band(high, 0xFF), bsr(low, 8), band(low, 0xFF)}
  end

  defp normalize_ip(ip), do: ip

  defp format_ip(ip) do
    ip
    |> :inet.ntoa()
    |> List.to_string()
  end

  defp parse_proxy_entry!(entry) when is_binary(entry) do
    trimmed = String.trim(entry)

    case String.split(trimmed, "/", parts: 2) do
      [address] ->
        ip = parse_raw_address!(address, entry)
        normalize_cidr(ip, address_bits(ip))

      [address, prefix] ->
        ip = parse_raw_address!(address, entry)
        normalize_cidr(ip, parse_prefix!(prefix, address_bits(ip), entry))
    end
  end

  defp parse_proxy_entry!({a, b, c, d} = ip)
       when is_integer(a) and is_integer(b) and is_integer(c) and is_integer(d) do
    normalize_cidr(ip, 32)
  end

  defp parse_proxy_entry!({a, b, c, d, e, f, g, h} = ip)
       when is_integer(a) and is_integer(b) and is_integer(c) and is_integer(d) and
              is_integer(e) and is_integer(f) and is_integer(g) and is_integer(h) do
    normalize_cidr(ip, 128)
  end

  defp parse_proxy_entry!({{a, b, c, d} = ip, prefix})
       when is_integer(a) and is_integer(b) and is_integer(c) and is_integer(d) and
              is_integer(prefix) do
    normalize_cidr(ip, prefix, 32)
  end

  defp parse_proxy_entry!({{a, b, c, d, e, f, g, h} = ip, prefix})
       when is_integer(a) and is_integer(b) and is_integer(c) and is_integer(d) and
              is_integer(e) and is_integer(f) and is_integer(g) and is_integer(h) and
              is_integer(prefix) do
    normalize_cidr(ip, prefix, 128)
  end

  defp parse_proxy_entry!(other) do
    raise ArgumentError, "invalid trusted proxy entry: #{inspect(other)}"
  end

  defp normalize_cidr(ip, prefix), do: normalize_cidr(ip, prefix, address_bits(ip))

  defp normalize_cidr(ip, prefix, max_bits) do
    if valid_ip?(ip) and prefix in 0..max_bits do
      normalize_mapped_cidr(ip, prefix)
    else
      raise ArgumentError, "invalid trusted proxy entry: #{inspect({ip, prefix})}"
    end
  end

  defp normalize_mapped_cidr({0, 0, 0, 0, 0, 0xFFFF, _high, _low} = ip, prefix)
       when prefix >= 96 do
    {normalize_ip(ip), prefix - 96}
  end

  defp normalize_mapped_cidr(ip, prefix) when tuple_size(ip) == 4, do: {ip, prefix}

  defp normalize_mapped_cidr({0, 0, 0, 0, 0, 0xFFFF, _high, _low}, prefix) do
    # Mapped peers are normalized to IPv4, so a mapped CIDR shorter than /96
    # cannot be matched consistently. Reject it instead of silently under-trusting.
    raise ArgumentError,
          "invalid trusted proxy entry: IPv4-mapped IPv6 CIDR prefix must be >= 96, got /#{prefix}"
  end

  defp normalize_mapped_cidr(ip, prefix), do: {ip, prefix}

  defp valid_ip?({a, b, c, d}), do: valid_ipv4_segments?([a, b, c, d])

  defp valid_ip?({a, b, c, d, e, f, g, h}),
    do: valid_ipv6_segments?([a, b, c, d, e, f, g, h])

  defp valid_ip?(_), do: false

  defp valid_ipv4_segments?(segments), do: Enum.all?(segments, &(&1 in 0..255))

  defp valid_ipv6_segments?(segments), do: Enum.all?(segments, &(&1 in 0..65_535))

  defp parse_raw_address!(address, original) do
    case :inet.parse_strict_address(String.to_charlist(String.trim(address))) do
      {:ok, ip} ->
        ip

      {:error, _reason} ->
        raise ArgumentError, "invalid trusted proxy entry: #{inspect(original)}"
    end
  end

  defp parse_prefix!(prefix, bits, original) do
    case Integer.parse(String.trim(prefix)) do
      {value, ""} when value >= 0 and value <= bits ->
        value

      _other ->
        raise ArgumentError, "invalid trusted proxy entry: #{inspect(original)}"
    end
  end
end
