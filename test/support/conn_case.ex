defmodule AuthifyWeb.ConnCase do
  @moduledoc """
  This module defines the test case to be used by
  tests that require setting up a connection.

  Such tests rely on `Phoenix.ConnTest` and also
  import other functionality to make it easier
  to build common data structures and query the data layer.

  Finally, if the test case interacts with the database,
  we enable the SQL sandbox, so changes done to the database
  are reverted at the end of every test. Use `async: true`
  to run tests concurrently — the sandbox and config cache
  bypass handle isolation automatically.
  """

  use ExUnit.CaseTemplate

  using do
    quote do
      # The default endpoint for testing
      @endpoint AuthifyWeb.Endpoint

      use AuthifyWeb, :verified_routes

      # Import conveniences for testing with connections
      import Plug.Conn
      import Phoenix.ConnTest
      import AuthifyWeb.ConnCase
      import Authify.TestUnique
    end
  end

  # Tests that MUST use async: false:
  #
  # - Maintenance controller tests — uses Oban.Testing with manual mode.
  # - LiveView tests (test/authify_web/live/) — Phoenix LiveView process management.
  # - Rate limiter tests (test/authify_web/plugs/rate_limiter_test.exs) — global Hammer
  #   buckets and Application-level rate_limiting_enabled config.
  # - Organization controller tests (test/authify_web/controllers/organizations_controller_test.exs)
  #   — the delete action's cascading DELETE can hold InnoDB locks past
  #   DBConnection's 15s deadline when run concurrently; MySQL does not support
  #   concurrent sandbox transactions.
  # - Multi-row global configuration mutation tests (test/authify_web/controllers/configuration_controller_test.exs
  #   and test/authify/configurations_test.exs) — they update multiple rows of the
  #   shared global configuration; different update paths can acquire those row
  #   locks in different orders. Tests updating a single shared global setting only
  #   contend on one row and may remain async.
  setup tags do
    Authify.DataCase.setup_sandbox(tags)

    if tags[:async] do
      # Bypass the ETS config cache for this process so async controller tests
      # always read from the sandbox DB.
      Authify.Configurations.Cache.bypass_for_test()
    else
      Authify.Configurations.Cache.clear()

      on_exit(fn ->
        Authify.Configurations.Cache.clear()
      end)
    end

    {:ok, conn: Phoenix.ConnTest.build_conn()}
  end

  @doc """
  Setup helper that registers and logs in a user.

      setup :register_and_log_in_user

  It stores an updated connection and a registered user in the
  test context.
  """
  def register_and_log_in_user(%{conn: conn}) do
    user = Authify.AccountsFixtures.user_fixture()
    %{conn: log_in_user(conn, user), user: user}
  end

  @doc """
  Logs the given `user` into the `conn`.

  It returns an updated `conn`.
  """
  def log_in_user(conn, user) do
    {:ok, token, _claims} = Authify.Guardian.encode_and_sign(user)

    conn
    |> Phoenix.ConnTest.init_test_session(%{})
    |> Plug.Conn.put_session(:guardian_default_token, token)
  end
end
