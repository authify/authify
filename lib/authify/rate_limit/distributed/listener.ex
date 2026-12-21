defmodule Authify.RateLimit.Distributed.Listener do
  @moduledoc false

  use GenServer

  alias Authify.RateLimit.{Distributed, Local}

  @resubscribe_interval 100

  def start_link(opts \\ []) do
    pubsub = Keyword.get(opts, :pubsub, Distributed.pubsub())
    topic = Keyword.get(opts, :topic, Distributed.topic())
    name = Keyword.get(opts, :name, __MODULE__)
    gen_opts = if name, do: [name: name], else: []

    GenServer.start_link(__MODULE__, {pubsub, topic}, gen_opts)
  end

  @impl true
  def init({pubsub, topic}) do
    state = %{
      pubsub: pubsub,
      topic: topic,
      monitor: nil,
      subscribed?: false,
      retry_timer: nil
    }

    {:ok, subscribe(state)}
  end

  @impl true
  def handle_info({:DOWN, ref, :process, _pid, _reason}, %{monitor: ref} = state) do
    state = %{state | monitor: nil, subscribed?: false}
    {:noreply, schedule_retry(state)}
  end

  def handle_info(:subscribe, state) do
    {:noreply, state |> clear_retry() |> subscribe()}
  end

  def handle_info({:authify_rate_limit, origin, operation}, state) do
    if origin != node() do
      apply_operation(operation)
    end

    {:noreply, state}
  end

  def handle_info(_message, state), do: {:noreply, state}

  defp subscribe(%{subscribed?: true} = state), do: state

  defp subscribe(state) do
    case Process.whereis(state.pubsub) do
      nil -> schedule_retry(state)
      pid -> subscribe_to(pid, state)
    end
  end

  defp subscribe_to(pid, state) do
    ref = Process.monitor(pid)

    try do
      :ok = Phoenix.PubSub.subscribe(state.pubsub, state.topic)
      %{state | monitor: ref, subscribed?: true}
    rescue
      _ -> subscription_failed(state, ref)
    catch
      _, _ -> subscription_failed(state, ref)
    end
  end

  defp subscription_failed(state, ref) do
    Process.demonitor(ref, [:flush])
    schedule_retry(%{state | monitor: nil, subscribed?: false})
  end

  defp schedule_retry(%{retry_timer: timer} = state) when is_reference(timer), do: state

  defp schedule_retry(state) do
    %{state | retry_timer: Process.send_after(self(), :subscribe, @resubscribe_interval)}
  end

  defp clear_retry(%{retry_timer: timer} = state) when is_reference(timer) do
    Process.cancel_timer(timer)
    %{state | retry_timer: nil}
  end

  defp clear_retry(state), do: state

  defp apply_operation(operation) do
    case operation do
      {:inc, key, scale, increment} -> Local.inc(key, scale, increment)
      {:set, key, scale, count} -> Local.set(key, scale, count)
      _operation -> :ok
    end
  rescue
    # The local ETS owner can restart independently of this listener. Drop an
    # operation received during that short window instead of crashing the
    # listener; subsequent hits will repopulate the local counter.
    _error in [ArgumentError] -> :ok
  end
end
