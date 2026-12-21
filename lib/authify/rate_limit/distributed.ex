defmodule Authify.RateLimit.Distributed do
  @moduledoc false

  require Logger

  alias Authify.RateLimit.Local

  @pubsub Authify.PubSub
  @topic "authify:rate_limit"
  @message_tag :authify_rate_limit

  def pubsub, do: @pubsub
  def topic, do: @topic

  def hit(key, scale, limit, increment \\ 1) do
    result = Local.hit(key, scale, limit, increment)
    broadcast({:inc, key, scale, increment})
    result
  end

  def inc(key, scale, increment \\ 1) do
    result = Local.inc(key, scale, increment)
    broadcast({:inc, key, scale, increment})
    result
  end

  def set(key, scale, count) do
    result = Local.set(key, scale, count)
    broadcast({:set, key, scale, count})
    result
  end

  def get(key, scale), do: Local.get(key, scale)
  def expires_at(key, scale), do: Local.expires_at(key, scale)

  @doc false
  def broadcast(operation) do
    message = {@message_tag, node(), operation}

    case Phoenix.PubSub.broadcast(@pubsub, @topic, message) do
      :ok ->
        :ok

      {:error, reason} ->
        Logger.warning("Rate limit PubSub broadcast failed: #{inspect(reason)}")
        :ok
    end
  rescue
    error ->
      # A PubSub restart must not take down the local rate-limit check. The
      # local counter still applies, while peers can catch up on later hits.
      Logger.warning("Rate limit PubSub broadcast failed: #{inspect(error)}")
      :ok
  end
end
