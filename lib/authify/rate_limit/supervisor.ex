defmodule Authify.RateLimit.Supervisor do
  @moduledoc false

  use Supervisor

  def start_link(opts \\ []) do
    name = Keyword.get(opts, :name, __MODULE__)
    gen_opts = if name, do: [name: name], else: []
    Supervisor.start_link(__MODULE__, opts, gen_opts)
  end

  @impl true
  def init(_opts) do
    children = [
      # PubSub must be available before the listener subscribes. The listener
      # monitors PubSub and resubscribes after a restart; one_for_one keeps the
      # local ETS table alive while PubSub is being restarted.
      {Phoenix.PubSub, name: Authify.PubSub},
      Authify.RateLimit
    ]

    Supervisor.init(children, strategy: :one_for_one)
  end
end
