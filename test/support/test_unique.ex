defmodule Authify.TestUnique do
  @moduledoc """
  Helpers for generating per-test unique values for columns with global unique
  indexes.

  MySQL/InnoDB deadlocks when concurrent transactions insert the same unique
  key: each transaction takes a shared lock during the duplicate-key check and
  then both try to acquire an insert-intention lock. Because sandbox tests run
  in concurrent transactions that are rolled back, hard-coded fixture values
  collide across async test modules.

  These helpers append a random suffix to the value, preserving the surrounding
  format (for example, email local parts) so assertions and validations keep
  working. Results are memoized in the calling process's dictionary: each
  ExUnit test runs in its own process, so repeated calls with the same base
  value inside a test return the same derived value while different tests get
  different values. Call these helpers in the test process and pass the
  computed value to spawned processes; a spawned process calling a helper
  directly receives its own independent suffix.

  Because `unique_email/1` preserves the local part (so username derivation from
  an email still works), callers creating a user in a shared organization such
  as `authify-global` should also use `unique_username/1` for the username.
  """

  @doc """
  Returns `base` with a random per-test suffix.

  If `base` is an email address, only the domain part is suffixed so the local
  part (often used to derive usernames) stays intact.
  """
  def unique_email(base) when is_binary(base) do
    memoize({:email, base}, fn ->
      case String.split(base, "@", parts: 2) do
        [local, domain] -> "#{local}@#{suffix_domain(domain)}"
        [_local] -> "#{base}-#{unique_suffix()}"
      end
    end)
  end

  @doc """
  Returns `base` domain with a random per-test suffix added to its first label.
  """
  def unique_domain(base) when is_binary(base) do
    normalized = String.downcase(base)
    memoize({:domain, normalized}, fn -> suffix_domain(normalized) end)
  end

  @doc """
  Returns `base` slug with a random per-test suffix.
  """
  def unique_slug(base) when is_binary(base) do
    memoize({:slug, base}, fn -> "#{base}-#{unique_suffix()}" end)
  end

  @doc """
  Returns `base` username with a random per-test suffix.
  """
  def unique_username(base) when is_binary(base) do
    memoize({:username, base}, fn -> "#{base}-#{unique_suffix()}" end)
  end

  @doc """
  Returns random lowercase Base32 text suitable for slugs, usernames, and
  domain labels.
  """
  def unique_suffix do
    :crypto.strong_rand_bytes(8)
    |> Base.encode32(case: :lower, padding: false)
  end

  defp suffix_domain(domain) do
    case String.split(domain, ".", parts: 2) do
      [label, rest] -> "#{label}-#{unique_suffix()}.#{rest}"
      [label] -> "#{label}-#{unique_suffix()}"
    end
  end

  defp memoize(key, fun) do
    process_key = {__MODULE__, key}

    case Process.get(process_key) do
      nil ->
        value = fun.()
        Process.put(process_key, value)
        value

      value ->
        value
    end
  end
end
