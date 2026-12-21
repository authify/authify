defmodule Authify.RateLimit do
  @moduledoc """
  Fixed-window rate limiting backed by Hammer's local ETS backend.

  The backend is selected with `config :authify, :rate_limit_backend, :ets` or
  `:distributed`. The `RATE_LIMIT_BACKEND` environment variable overrides the
  application setting at runtime. Production defaults to `:distributed`;
  development and test default to `:ets`.

  The distributed backend keeps Hammer's fixed-window counters in local ETS and
  broadcasts increments and sets through `Phoenix.PubSub`. Each node applies
  increments and sets from other nodes to its own ETS table. Messages include
  their origin node so a node does not apply its own broadcasts twice.

  Distributed counters are approximate and eventually consistent. PubSub
  propagation latency can allow a brief overrun, new nodes start with empty
  counters, and network splits can undercount. Resets propagate on a best-effort
  basis. All nodes in a cluster should use the same backend. Restart the
  application after changing the backend so the listener is supervised correctly.
  Operations are applied to the receiver's current fixed window, so a message
  delayed across a window boundary can be counted in a different window. PubSub
  does not provide a global order across publishers, so increments and resets
  can also arrive out of order.
  """

  alias Authify.RateLimit.{Distributed, Local}

  @backends [:ets, :distributed]

  @doc """
  Returns the configured backend, validating application and environment config.
  """
  @spec backend() :: :ets | :distributed
  def backend do
    configured =
      case System.get_env("RATE_LIMIT_BACKEND") do
        nil -> Application.get_env(:authify, :rate_limit_backend, default_backend())
        value -> value
      end

    normalize_backend(configured)
  end

  @doc false
  def child_spec(opts) do
    %{
      id: __MODULE__,
      start: {__MODULE__, :start_link, [opts]},
      type: :supervisor,
      restart: :permanent
    }
  end

  @doc false
  def start_link(opts \\ []) do
    # Validate at startup as well as on each public operation.
    backend = backend()

    local_opts = Keyword.drop(opts, [:name, :listener_name])

    children = [{Local, local_opts}] ++ listener_children(backend, opts)

    supervisor_opts = [strategy: :one_for_one] ++ Keyword.take(opts, [:name])
    Supervisor.start_link(children, supervisor_opts)
  end

  defp listener_children(:ets, _opts), do: []

  defp listener_children(:distributed, opts) do
    listener_opts = [
      pubsub: Distributed.pubsub(),
      topic: Distributed.topic()
    ]

    listener_opts =
      case Keyword.fetch(opts, :listener_name) do
        {:ok, name} -> Keyword.put(listener_opts, :name, name)
        :error -> listener_opts
      end

    [{Distributed.Listener, listener_opts}]
  end

  @doc """
  Checks a fixed-window limit and increments its counter.

  Returns `{:allow, count}` or `{:deny, retry_after_ms}`.
  """
  def hit(key, scale, limit, increment \\ 1) do
    module = backend_module()
    module.hit(key, scale, limit, increment)
  end

  @doc """
  Increments a counter without performing a limit check.
  """
  def inc(key, scale, increment \\ 1) do
    module = backend_module()
    module.inc(key, scale, increment)
  end

  @doc """
  Sets the current fixed-window counter value.
  """
  def set(key, scale, count) do
    module = backend_module()
    module.set(key, scale, count)
  end

  @doc """
  Returns the local counter value for the current fixed window.
  """
  def get(key, scale) do
    module = backend_module()
    module.get(key, scale)
  end

  @doc """
  Returns the local expiration time for the current fixed window.
  """
  def expires_at(key, scale) do
    module = backend_module()
    module.expires_at(key, scale)
  end

  defp backend_module do
    case backend() do
      :ets -> Local
      :distributed -> Distributed
    end
  end

  defp default_backend do
    if Application.get_env(:authify, :env) == :prod, do: :distributed, else: :ets
  end

  defp normalize_backend(value) when value in [:ets, "ets", ":ets"], do: :ets

  defp normalize_backend(value) when value in [:distributed, "distributed", ":distributed"],
    do: :distributed

  defp normalize_backend(value) do
    raise ArgumentError, """
    invalid rate limit backend #{inspect(value)}.
    Set RATE_LIMIT_BACKEND or config :authify, :rate_limit_backend to one of:
    #{Enum.map_join(@backends, ", ", &inspect/1)}.
    """
  end
end
