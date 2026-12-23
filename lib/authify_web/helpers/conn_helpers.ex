defmodule AuthifyWeb.Helpers.ConnHelpers do
  @moduledoc """
  Helper functions for extracting information from Plug.Conn structs.
  """

  alias AuthifyWeb.Helpers.ClientIP

  @doc """
  Extracts the client IP address from the connection.

  `X-Forwarded-For` is honored only when the immediate peer is a configured
  trusted proxy (see `AuthifyWeb.Helpers.ClientIP`); otherwise the direct
  `remote_ip` is returned.
  """
  defdelegate get_client_ip(conn), to: ClientIP

  @doc """
  Extracts the user agent from the connection.

  Returns "Unknown" if no user agent header is present.
  """
  def get_user_agent(conn) do
    case Plug.Conn.get_req_header(conn, "user-agent") do
      [user_agent | _] -> user_agent
      [] -> "Unknown"
    end
  end
end
