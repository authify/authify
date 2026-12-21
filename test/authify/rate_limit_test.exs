defmodule Authify.RateLimitTest do
  use ExUnit.Case, async: false

  alias Authify.RateLimit
  alias Authify.RateLimit.Local

  setup do
    original_backend = Application.get_env(:authify, :rate_limit_backend)
    original_env = System.get_env("RATE_LIMIT_BACKEND")
    System.delete_env("RATE_LIMIT_BACKEND")

    on_exit(fn ->
      restore_env("RATE_LIMIT_BACKEND", original_env)
      restore_application_env(:rate_limit_backend, original_backend)
    end)

    :ok
  end

  test "application config can select local ETS" do
    Application.put_env(:authify, :rate_limit_backend, :ets)
    assert RateLimit.backend() == :ets
  end

  test "application config selects the distributed backend" do
    Application.put_env(:authify, :rate_limit_backend, :distributed)
    assert RateLimit.backend() == :distributed
  end

  test "string backend config is accepted" do
    Application.put_env(:authify, :rate_limit_backend, "distributed")
    assert RateLimit.backend() == :distributed
  end

  test "runtime environment overrides application config" do
    Application.put_env(:authify, :rate_limit_backend, :ets)
    System.put_env("RATE_LIMIT_BACKEND", "distributed")
    assert RateLimit.backend() == :distributed

    System.put_env("RATE_LIMIT_BACKEND", "ets")
    assert RateLimit.backend() == :ets
  end

  test "invalid application config fails clearly" do
    Application.put_env(:authify, :rate_limit_backend, :redis)

    assert_raise ArgumentError, ~r/invalid rate limit backend.*:ets.*:distributed/s, fn ->
      RateLimit.backend()
    end
  end

  test "invalid runtime config fails clearly" do
    System.put_env("RATE_LIMIT_BACKEND", "postgres")

    assert_raise ArgumentError, ~r/invalid rate limit backend.*postgres/s, fn ->
      RateLimit.backend()
    end
  end

  test "local backend preserves the fixed-window API" do
    key = "rate-limit-local-#{System.unique_integer([:positive])}"
    scale = 3_600_000
    on_exit(fn -> Local.set(key, scale, 0) end)

    assert {:allow, 1} = RateLimit.hit(key, scale, 2)
    assert {:allow, 2} = RateLimit.hit(key, scale, 2, 1)
    assert {:deny, retry_after_ms} = RateLimit.hit(key, scale, 2)
    assert is_integer(retry_after_ms)
    assert retry_after_ms >= 0
    assert RateLimit.get(key, scale) == 3
    assert RateLimit.set(key, scale, 0) == 0
    assert RateLimit.get(key, scale) == 0
  end

  test "application supervision starts PubSub and the rate limiter" do
    children = Supervisor.which_children(Authify.RateLimit.Supervisor)

    assert Enum.any?(children, fn {id, _pid, _type, _modules} ->
             id == Phoenix.PubSub.Supervisor
           end)

    assert Enum.any?(children, fn {id, _pid, _type, _modules} -> id == RateLimit end)
    assert Process.whereis(Authify.PubSub)
  end

  test "distributed listener can be started and stopped independently" do
    topic = "rate-limit-listener-#{System.unique_integer([:positive])}"

    {:ok, listener} =
      Authify.RateLimit.Distributed.Listener.start_link(
        pubsub: Authify.PubSub,
        topic: topic,
        name: nil
      )

    on_exit(fn ->
      if Process.alive?(listener), do: GenServer.stop(listener)
    end)

    assert Process.alive?(listener)
    assert :ok = GenServer.stop(listener)
    refute Process.alive?(listener)
  end

  defp restore_env(name, nil), do: System.delete_env(name)
  defp restore_env(name, value), do: System.put_env(name, value)

  defp restore_application_env(key, nil), do: Application.delete_env(:authify, key)

  defp restore_application_env(key, value),
    do: Application.put_env(:authify, key, value)
end
