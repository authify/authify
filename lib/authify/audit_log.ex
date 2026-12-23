defmodule Authify.AuditLog do
  @moduledoc """
  The AuditLog context for security and authentication events.

  Provides functions to log and query audit events for security monitoring,
  compliance, and debugging purposes.

  ## Scaling Notes

  Currently uses MySQL for audit storage. This is suitable for most deployments
  up to ~10k events/second. Future scaling options include:
  - Table partitioning by date (for >10M rows)
  - Archival to cold storage (S3, etc.)
  - Migration to time-series DB (ClickHouse, TimescaleDB) for extreme scale
  """

  import Ecto.Query, warn: false

  alias Authify.AuditLog.Event
  alias Authify.AuditLog.Signer
  alias Authify.Configurations
  alias Authify.Repo

  @doc """
  Logs a security or authentication event.

  ## Parameters

    * `event_type` - The type of event (atom or string from Event.event_types/0)
    * `attrs` - Map containing:
      * `:organization_id` - Required. The organization this event belongs to
      * `:actor_type` - Required. One of: "user", "api_client", "application", "system"
      * `:outcome` - Required. One of: "success", "failure", "denied"
      * `:actor_id` - Optional. Polymorphic ID of the actor (user_id, application_id, etc.)
      * `:actor_name` - Optional. Display name for the actor
      * `:resource_type` - Optional. The type of resource affected (e.g., "user", "oauth_application")
      * `:resource_id` - Optional. The ID of the resource affected
      * `:ip_address` - Optional. IP address of the actor
      * `:user_agent` - Optional. User agent string
      * `:metadata` - Optional. Map of additional event-specific data

  ## Examples

      iex> log_event(:login_success, %{
      ...>   organization_id: 1,
      ...>   actor_type: "user",
      ...>   actor_id: 123,
      ...>   outcome: "success",
      ...>   ip_address: "192.168.1.1"
      ...> })
      {:ok, %Event{}}

      iex> log_event(:oauth_token_granted, %{
      ...>   organization_id: 1,
      ...>   actor_type: "application",
      ...>   actor_id: 456,
      ...>   actor_name: "Mobile App",
      ...>   outcome: "success",
      ...>   resource_type: "oauth_token",
      ...>   resource_id: 789,
      ...>   metadata: %{client_id: "abc123", scopes: ["read", "write"]}
      ...> })
      {:ok, %Event{}}

  """
  def log_event(event_type, attrs) when is_atom(event_type) do
    log_event(to_string(event_type), attrs)
  end

  def log_event(event_type, attrs) when is_binary(event_type) do
    org_id = Map.get(attrs, :organization_id) || Map.get(attrs, "organization_id")
    attrs = Map.put(attrs, :event_type, event_type)

    case %Event{} |> Event.changeset(attrs) |> Repo.insert() do
      {:ok, event} ->
        :telemetry.execute(
          [:authify, :audit_log, :event],
          %{system_time: System.system_time()},
          %{
            event_type: event.event_type,
            organization_id: event.organization_id,
            actor_id: event.actor_id,
            actor_type: event.actor_type,
            resource_type: event.resource_type,
            resource_id: event.resource_id,
            outcome: event.outcome
          }
        )

        {:ok, maybe_sign_event(event, org_id)}

      error ->
        error
    end
  end

  @doc """
  Logs an event asynchronously without waiting for the result.

  Useful for high-throughput scenarios where you don't want to block on audit logging.
  Errors are logged but not propagated to the caller.

  In test environment, falls back to synchronous logging to avoid Ecto sandbox issues.

  ## Examples

      iex> log_event_async(:login_success, %{organization_id: 1, ...})
      :ok

  """
  def log_event_async(event_type, attrs) do
    # In test environment, use synchronous logging to avoid sandbox issues
    if Application.get_env(:authify, :env) == :test do
      case log_event(event_type, attrs) do
        {:ok, _event} ->
          :ok

        {:error, changeset} ->
          require Logger
          Logger.error("Failed to log audit event: #{inspect(changeset)}")
          :ok
      end
    else
      Task.start(fn ->
        case log_event(event_type, attrs) do
          {:ok, _event} ->
            :ok

          {:error, changeset} ->
            require Logger
            Logger.error("Failed to log audit event: #{inspect(changeset)}")
        end
      end)
    end

    :ok
  end

  @doc """
  Lists audit events with optional filtering.

  ## Options

    * `:organization_id` - Filter by organization (required for non-global admins)
    * `:actor_type` - Filter by actor type ("user", "application", "system")
    * `:actor_id` - Filter by actor ID (polymorphic)
    * `:event_type` - Filter by event type
    * `:outcome` - Filter by outcome
    * `:resource_type` - Filter by resource type
    * `:resource_id` - Filter by resource ID
    * `:from_date` - Filter events after this datetime
    * `:to_date` - Filter events before this datetime
    * `:limit` - Maximum number of results (default: 100)
    * `:offset` - Number of results to skip (default: 0)
    * `:order_by` - Order results (default: [desc: :inserted_at])

  ## Examples

      iex> list_events(organization_id: 1, event_type: "login_success", limit: 50)
      [%Event{}, ...]

  """
  def list_events(opts \\ []) do
    Event
    |> apply_filters(opts)
    |> apply_pagination(opts)
    |> Repo.all()
  end

  @doc """
  Counts audit events matching the given filters.

  Accepts the same filter options as `list_events/1`.

  ## Examples

      iex> count_events(organization_id: 1, event_type: "login_failure")
      42

  """
  def count_events(opts \\ []) do
    Event
    |> apply_filters(opts)
    |> Repo.aggregate(:count, :id)
  end

  @doc """
  Gets a single event by ID.

  ## Examples

      iex> get_event(123, organization_id: 1)
      {:ok, %Event{}}

      iex> get_event(999, organization_id: 1)
      {:error, :not_found}

  """
  def get_event(id, opts \\ []) do
    query =
      Event
      |> where([e], e.id == ^id)
      |> apply_filters(opts)

    case Repo.one(query) do
      nil -> {:error, :not_found}
      event -> {:ok, event}
    end
  end

  @doc """
  Gets event statistics for a given time period.

  Returns counts grouped by event type, outcome, etc.

  ## Examples

      iex> get_event_stats(organization_id: 1, from_date: ~U[2025-10-01 00:00:00Z])
      %{
        total: 1000,
        by_event_type: %{"login_success" => 800, "login_failure" => 200},
        by_outcome: %{"success" => 850, "failure" => 150}
      }

  """
  def get_event_stats(opts \\ []) do
    base_query = apply_filters(Event, opts)

    %{
      total: Repo.aggregate(base_query, :count, :id),
      by_event_type: count_by_field(base_query, :event_type),
      by_outcome: count_by_field(base_query, :outcome),
      by_actor_type: count_by_field(base_query, :actor_type)
    }
  end

  # Private helper functions

  defp apply_filters(query, opts) do
    query
    |> apply_organization_filter(opts[:organization_id])
    |> apply_actor_type_filter(opts[:actor_type])
    |> apply_actor_id_filter(opts[:actor_id])
    |> apply_category_filter(opts[:category])
    |> apply_event_type_filter(opts[:event_type])
    |> apply_outcome_filter(opts[:outcome])
    |> apply_resource_type_filter(opts[:resource_type])
    |> apply_resource_id_filter(opts[:resource_id])
    |> apply_actor_name_filter(opts[:actor_name])
    |> apply_date_from_filter(opts[:date_from])
    |> apply_date_to_filter(opts[:date_to])
    |> apply_from_date_filter(opts[:from_date])
    |> apply_to_date_filter(opts[:to_date])
  end

  defp apply_organization_filter(query, nil), do: query

  defp apply_organization_filter(query, org_id) do
    where(query, [e], e.organization_id == ^org_id)
  end

  defp apply_actor_type_filter(query, nil), do: query

  defp apply_actor_type_filter(query, actor_type) do
    where(query, [e], e.actor_type == ^actor_type)
  end

  defp apply_actor_id_filter(query, nil), do: query

  defp apply_actor_id_filter(query, actor_id) do
    where(query, [e], e.actor_id == ^actor_id)
  end

  defp apply_category_filter(query, nil), do: query
  defp apply_category_filter(query, ""), do: query

  defp apply_category_filter(query, "scim") do
    where(query, [e], like(e.event_type, "scim_%"))
  end

  defp apply_category_filter(query, "auth") do
    where(
      query,
      [e],
      like(e.event_type, "%login%") or like(e.event_type, "%logout%") or
        like(e.event_type, "%session%") or like(e.event_type, "%password%")
    )
  end

  defp apply_category_filter(query, "user") do
    where(
      query,
      [e],
      like(e.event_type, "%user%") and not like(e.event_type, "scim_%")
    )
  end

  defp apply_category_filter(query, _), do: query

  defp apply_event_type_filter(query, nil), do: query
  defp apply_event_type_filter(query, ""), do: query

  defp apply_event_type_filter(query, event_type) do
    where(query, [e], e.event_type == ^event_type)
  end

  defp apply_outcome_filter(query, nil), do: query
  defp apply_outcome_filter(query, ""), do: query

  defp apply_outcome_filter(query, outcome) do
    where(query, [e], e.outcome == ^outcome)
  end

  defp apply_resource_type_filter(query, nil), do: query

  defp apply_resource_type_filter(query, resource_type) do
    where(query, [e], e.resource_type == ^resource_type)
  end

  defp apply_resource_id_filter(query, nil), do: query

  defp apply_resource_id_filter(query, resource_id) do
    where(query, [e], e.resource_id == ^resource_id)
  end

  defp apply_actor_name_filter(query, nil), do: query
  defp apply_actor_name_filter(query, ""), do: query

  defp apply_actor_name_filter(query, actor_name) do
    where(query, [e], ilike(e.actor_name, ^"%#{actor_name}%"))
  end

  defp apply_date_from_filter(query, nil), do: query

  defp apply_date_from_filter(query, date_from) do
    {:ok, datetime} = DateTime.new(date_from, ~T[00:00:00])
    where(query, [e], e.inserted_at >= ^datetime)
  end

  defp apply_date_to_filter(query, nil), do: query

  defp apply_date_to_filter(query, date_to) do
    {:ok, datetime} = DateTime.new(date_to, ~T[23:59:59])
    where(query, [e], e.inserted_at <= ^datetime)
  end

  defp apply_from_date_filter(query, nil), do: query

  defp apply_from_date_filter(query, from_date) do
    where(query, [e], e.inserted_at >= ^from_date)
  end

  defp apply_to_date_filter(query, nil), do: query

  defp apply_to_date_filter(query, to_date) do
    where(query, [e], e.inserted_at <= ^to_date)
  end

  defp apply_pagination(query, opts) do
    limit = Keyword.get(opts, :limit, 100)
    offset = Keyword.get(opts, :offset, 0)
    order_by = Keyword.get(opts, :order_by, desc: :inserted_at)

    query
    |> limit(^limit)
    |> offset(^offset)
    |> order_by(^order_by)
  end

  defp count_by_field(query, field) do
    query
    |> group_by([e], field(e, ^field))
    |> select([e], {field(e, ^field), count(e.id)})
    |> Repo.all()
    |> Map.new()
  end

  defp maybe_sign_event(event, org_id) when is_integer(org_id) do
    if Configurations.get_setting("Organization", org_id, :sign_audit_logs) do
      case Signer.sign(event, org_id) do
        {:ok, signature, cert_id} ->
          event
          |> Event.signature_changeset(%{signature: signature, signing_certificate_id: cert_id})
          |> Repo.update!()

        {:error, _reason} ->
          event
      end
    else
      event
    end
  end

  defp maybe_sign_event(event, _org_id), do: event

  @doc """
  Gets a single event by ID, raising if not found.

  ## Examples

      iex> get_event!(123)
      %Event{}

      iex> get_event!(999)
      ** (Ecto.NoResultsError)

  """
  def get_event!(id) do
    Repo.get!(Event, id)
  end

  @doc """
  Preloads associations for an event.

  ## Examples

      iex> preload_event(event)
      %Event{organization: %Organization{}}

  """
  def preload_event(event) do
    Repo.preload(event, [:organization])
  end

  @doc """
  Helper to extract actor information from a Phoenix connection.

  ## Examples

      iex> actor_from_conn(conn, current_user)
      %{
        actor_type: "user",
        actor_id: 123,
        actor_name: "John Doe",
        ip_address: "192.168.1.1",
        user_agent: "Mozilla/5.0..."
      }

  """
  def actor_from_conn(conn, user \\ nil) do
    %{
      actor_type: if(user, do: "user", else: "system"),
      actor_id: user && user.id,
      actor_name: user && "#{user.first_name} #{user.last_name}",
      ip_address: AuthifyWeb.Helpers.ConnHelpers.get_client_ip(conn),
      user_agent: Plug.Conn.get_req_header(conn, "user-agent") |> List.first()
    }
  end

  @doc """
  Helper to extract actor information from an API client/application.

  ## Examples

      iex> actor_from_application(oauth_app, conn)
      %{
        actor_type: "application",
        actor_id: 456,
        actor_name: "Mobile App",
        ip_address: "192.168.1.1",
        metadata: %{client_id: "abc123"}
      }

  """
  def actor_from_application(application, conn) do
    %{
      actor_type: "application",
      actor_id: application.id,
      actor_name: application.name,
      ip_address: AuthifyWeb.Helpers.ConnHelpers.get_client_ip(conn),
      user_agent: Plug.Conn.get_req_header(conn, "user-agent") |> List.first(),
      metadata: %{client_id: application.client_id}
    }
  end
end
