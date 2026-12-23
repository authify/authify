defmodule Authify.TestUniqueTest do
  use ExUnit.Case, async: true

  import Authify.TestUnique

  test "email values are unique per process but preserve the local part" do
    parent = self()

    values =
      for _ <- 1..8 do
        Task.async(fn ->
          value = unique_email("alice@example.com")
          send(parent, {:email, value})
          value
        end)
      end
      |> Enum.map(&Task.await/1)

    assert length(Enum.uniq(values)) == length(values)
    assert Enum.all?(values, &String.starts_with?(&1, "alice@example-"))
    assert Enum.all?(values, &String.ends_with?(&1, ".com"))
  end

  test "values are memoized within a single test process" do
    assert unique_email("alice@example.com") == unique_email("alice@example.com")
    assert unique_domain("sso.example.com") == unique_domain("SSO.EXAMPLE.COM")
    assert unique_slug("acme") == unique_slug("acme")
    assert unique_username("globaladmin") == unique_username("globaladmin")
  end

  test "derived values keep their original format" do
    email = unique_email("alice@example.com")
    assert email =~ ~r/^alice@example-[a-z0-9]+\.com$/

    domain = unique_domain("sso.acme.com")
    assert domain =~ ~r/^sso-[a-z0-9]+\.acme\.com$/

    slug = unique_slug("acme")
    assert slug =~ ~r/^acme-[a-z0-9]+$/

    username = unique_username("globaladmin")
    assert username =~ ~r/^globaladmin-[a-z0-9]+$/
  end
end
