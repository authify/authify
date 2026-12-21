defmodule Authify.RateLimit.DistributedTest do
  use ExUnit.Case, async: false

  alias Authify.RateLimit
  alias Authify.RateLimit.Distributed
  alias Authify.RateLimit.Distributed.Listener
  alias Authify.RateLimit.Local

  @scale 3_600_000

  setup do
    original_backend = Application.get_env(:authify, :rate_limit_backend)
    original_env = System.get_env("RATE_LIMIT_BACKEND")
    System.delete_env("RATE_LIMIT_BACKEND")

    listener =
      case Process.whereis(Listener) do
        nil -> start_supervised!({Listener, [name: nil]})
        pid -> pid
      end

    :ok = Phoenix.PubSub.subscribe(Authify.PubSub, Distributed.topic())

    on_exit(fn ->
      Phoenix.PubSub.unsubscribe(Authify.PubSub, Distributed.topic())
      restore_env("RATE_LIMIT_BACKEND", original_env)
      restore_application_env(:rate_limit_backend, original_backend)
    end)

    {:ok, listener: listener}
  end

  test "distributed hits update local ETS and broadcast an origin-tagged increment" do
    use_distributed_backend()
    key = unique_key("hit")
    on_exit(fn -> Local.set(key, @scale, 0) end)

    assert {:allow, 1} = RateLimit.hit(key, @scale, 5)
    assert_receive {:authify_rate_limit, origin, {:inc, ^key, @scale, 1}}
    assert origin == node()
    assert Local.get(key, @scale) == 1

    # The local listener receives its own broadcast too, but must not count it
    # a second time.
    assert {:noreply, %{}} =
             Listener.handle_info(
               {:authify_rate_limit, node(), {:inc, key, @scale, 1}},
               %{}
             )

    assert Local.get(key, @scale) == 1
  end

  test "hit with an explicit increment propagates that increment" do
    use_distributed_backend()
    key = unique_key("hit-increment")
    on_exit(fn -> Local.set(key, @scale, 0) end)

    assert {:allow, 2} = RateLimit.hit(key, @scale, 5, 2)
    assert_receive {:authify_rate_limit, _origin, {:inc, ^key, @scale, 2}}
    assert Local.get(key, @scale) == 2
  end

  test "remote increment messages are applied to local ETS", %{listener: listener} do
    key = unique_key("remote-inc")
    on_exit(fn -> Local.set(key, @scale, 0) end)
    Local.set(key, @scale, 0)

    message = {:authify_rate_limit, :peer@host, {:inc, key, @scale, 2}}
    send(listener, message)
    :sys.get_state(listener)
    assert Local.get(key, @scale) == 2
  end

  test "messages from the local origin are ignored" do
    key = unique_key("own-inc")
    on_exit(fn -> Local.set(key, @scale, 0) end)
    Local.set(key, @scale, 0)

    message = {:authify_rate_limit, node(), {:inc, key, @scale, 4}}
    assert {:noreply, %{}} = Listener.handle_info(message, %{})
    assert Local.get(key, @scale) == 0
  end

  test "remote set messages propagate resets", %{listener: listener} do
    key = unique_key("remote-set")
    on_exit(fn -> Local.set(key, @scale, 0) end)
    Local.set(key, @scale, 4)

    message = {:authify_rate_limit, :peer@host, {:set, key, @scale, 0}}
    send(listener, message)
    :sys.get_state(listener)
    assert Local.get(key, @scale) == 0
  end

  test "distributed sets broadcast reset operations" do
    use_distributed_backend()
    key = unique_key("set")
    on_exit(fn -> Local.set(key, @scale, 0) end)
    Local.set(key, @scale, 4)

    assert RateLimit.set(key, @scale, 0) == 0
    assert_receive {:authify_rate_limit, origin, {:set, ^key, @scale, 0}}
    assert origin == node()
    assert Local.get(key, @scale) == 0
  end

  test "the test helper clears counters through the distributed backend" do
    use_distributed_backend()
    key = "auth:127.0.0.1"
    Local.set(key, 60_000, 2)

    Authify.RateLimitTestHelper.clear_rate_limits()

    assert Local.get(key, 60_000) == 0
    assert_receive {:authify_rate_limit, _origin, {:set, ^key, 60_000, 0}}
  end

  defp use_distributed_backend do
    System.delete_env("RATE_LIMIT_BACKEND")
    Application.put_env(:authify, :rate_limit_backend, :distributed)
  end

  defp unique_key(prefix), do: "#{prefix}-#{System.unique_integer([:positive])}"

  defp restore_env(name, nil), do: System.delete_env(name)
  defp restore_env(name, value), do: System.put_env(name, value)

  defp restore_application_env(key, nil), do: Application.delete_env(:authify, key)

  defp restore_application_env(key, value),
    do: Application.put_env(:authify, key, value)
end
