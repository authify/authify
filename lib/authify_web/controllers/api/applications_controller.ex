defmodule AuthifyWeb.API.ApplicationsController do
  use AuthifyWeb.API.BaseController

  alias Authify.OAuth
  alias AuthifyWeb.Helpers.AuditHelper

  @allowed_body_params ~w(application)

  # Helper to check if user has permission for an application type
  defp can_access_application_type?(scopes, application_type, :read) do
    case application_type do
      "management_api_app" -> "management_app:read" in scopes or "management_app:write" in scopes
      "oauth2_app" -> "applications:read" in scopes or "applications:write" in scopes
      _ -> false
    end
  end

  defp can_access_application_type?(scopes, application_type, :write) do
    case application_type do
      "management_api_app" -> "management_app:write" in scopes
      "oauth2_app" -> "applications:write" in scopes
      _ -> false
    end
  end

  @doc """
  GET /{org_slug}/api/applications

  Returns a paginated list of OAuth applications for the organization.
  Requires applications:read for oauth2_app types and/or management_app:read for management_api_app types.
  """
  def index(conn, params) do
    scopes = conn.assigns[:current_scopes] || []
    organization = conn.assigns.current_organization

    # Check if user has at least one valid scope
    has_oauth_read = "applications:read" in scopes or "applications:write" in scopes
    has_mgmt_read = "management_app:read" in scopes or "management_app:write" in scopes

    if has_oauth_read or has_mgmt_read do
      {page, per_page} =
        AuthifyWeb.Controllers.Shared.ResourceHelpers.parse_api_pagination(params)

      # Determine which application types the user can see
      allowed_types =
        []
        |> then(fn types -> if has_oauth_read, do: ["oauth2_app" | types], else: types end)
        |> then(fn types -> if has_mgmt_read, do: ["management_api_app" | types], else: types end)

      # Fetch applications filtered by allowed types
      {applications, total} =
        OAuth.list_all_applications(organization, allowed_types, page: page, per_page: per_page)

      page_info = %{
        page: page,
        per_page: per_page,
        total: total
      }

      render_collection_response(conn, applications,
        resource_type: "application",
        page_info: page_info,
        exclude: [:client_secret]
      )
    else
      render_error_response(
        conn,
        :forbidden,
        "insufficient_scope",
        "Requires applications:read or management_app:read scope"
      )
    end
  end

  @doc """
  GET /{org_slug}/api/applications/:id

  Get a specific OAuth application by ID.
  Requires applications:read for oauth2_app or management_app:read for management_api_app.
  """
  def show(conn, %{"id" => id}) do
    scopes = conn.assigns[:current_scopes] || []
    organization = conn.assigns.current_organization

    try do
      application = OAuth.get_application!(id, organization)

      if can_access_application_type?(scopes, application.application_type, :read) do
        render_api_response(conn, application,
          resource_type: "application",
          exclude: [:client_secret]
        )
      else
        render_error_response(
          conn,
          :forbidden,
          "insufficient_scope",
          "Requires #{scope_for_type(application.application_type, :read)} scope"
        )
      end
    rescue
      Ecto.NoResultsError ->
        render_error_response(
          conn,
          :not_found,
          "resource_not_found",
          "Application not found in organization"
        )
    end
  end

  defp scope_for_type("management_api_app", :read), do: "management_app:read"
  defp scope_for_type("management_api_app", :write), do: "management_app:write"
  defp scope_for_type("oauth2_app", :read), do: "applications:read"
  defp scope_for_type("oauth2_app", :write), do: "applications:write"
  defp scope_for_type(_, _), do: "unknown"

  @doc """
  POST /{org_slug}/api/applications

  Create a new OAuth application in the current organization.
  Requires applications:write for oauth2_app or management_app:write for
  management_api_app, and an administrator actor: application management can
  grant management scopes and mint service-account (client_credentials)
  credentials whose actor passes `admin_actor?/1`, so it is restricted to
  organization administrators to close that escalation path.
  """
  def create(conn, _params) do
    case ensure_admin_actor(conn, "Only organization administrators may manage applications") do
      :ok ->
        create_application(conn)

      {:error, response} ->
        response
    end
  end

  defp create_application(conn) do
    case validate_application_body(conn) do
      :ok ->
        application_params = conn.body_params["application"]
        scopes = conn.assigns[:current_scopes] || []
        organization = conn.assigns.current_organization

        # Determine the application type from params (default to oauth2_app)
        app_type = application_params["application_type"] || "oauth2_app"

        if can_access_application_type?(scopes, app_type, :write) do
          case ensure_application_scope_entitlement(conn, application_params, []) do
            :ok ->
              attrs = Map.put(application_params, "organization_id", organization.id)

              case OAuth.create_application(attrs) do
                {:ok, application} ->
                  handle_application_created(conn, application)

                {:error, changeset} ->
                  render_validation_errors(conn, changeset)
              end

            {:error, response} ->
              response
          end
        else
          render_error_response(
            conn,
            :forbidden,
            "insufficient_scope",
            "Requires #{scope_for_type(app_type, :write)} scope"
          )
        end

      {:error, details} ->
        render_error_response(
          conn,
          :unprocessable_entity,
          "validation_failed",
          "The request data failed validation",
          details
        )
    end
  end

  @doc """
  PUT /{org_slug}/api/applications/:id

  Update an OAuth application's configuration.
  Requires applications:write for oauth2_app or management_app:write for
  management_api_app, and an administrator actor (see `create/1`).
  """
  def update(conn, %{"id" => id}) do
    case ensure_admin_actor(conn, "Only organization administrators may manage applications") do
      :ok ->
        update_application(conn, id)

      {:error, response} ->
        response
    end
  end

  defp update_application(conn, id) do
    case validate_application_body(conn) do
      :ok ->
        application_params = conn.body_params["application"]
        scopes = conn.assigns[:current_scopes] || []
        organization = conn.assigns.current_organization

        try do
          application = OAuth.get_application!(id, organization)

          if can_access_application_type?(scopes, application.application_type, :write) do
            existing_scopes = OAuth.Application.scopes_list(application)

            case ensure_application_scope_entitlement(conn, application_params, existing_scopes) do
              :ok ->
                case OAuth.update_application(application, application_params) do
                  {:ok, updated_application} ->
                    # Log audit event
                    AuditHelper.log_event_async(
                      conn,
                      :oauth_client_updated,
                      "oauth_application",
                      updated_application.id,
                      "success",
                      %{
                        application_type: updated_application.application_type,
                        name: updated_application.name,
                        changes: Map.keys(application_params)
                      }
                    )

                    render_api_response(conn, updated_application,
                      resource_type: "application",
                      exclude: [:client_secret]
                    )

                  {:error, changeset} ->
                    render_validation_errors(conn, changeset)
                end

              {:error, response} ->
                response
            end
          else
            render_error_response(
              conn,
              :forbidden,
              "insufficient_scope",
              "Requires #{scope_for_type(application.application_type, :write)} scope"
            )
          end
        rescue
          Ecto.NoResultsError ->
            render_error_response(
              conn,
              :not_found,
              "resource_not_found",
              "Application not found in organization"
            )
        end

      {:error, details} ->
        render_error_response(
          conn,
          :unprocessable_entity,
          "validation_failed",
          "The request data failed validation",
          details
        )
    end
  end

  @doc """
  DELETE /{org_slug}/api/applications/:id

  Delete an OAuth application from the organization.
  Requires applications:write for oauth2_app or management_app:write for
  management_api_app, and an administrator actor (see `create/1`).
  """
  def delete(conn, %{"id" => id}) do
    case ensure_admin_actor(conn, "Only organization administrators may manage applications") do
      :ok ->
        delete_application(conn, id)

      {:error, response} ->
        response
    end
  end

  defp delete_application(conn, id) do
    scopes = conn.assigns[:current_scopes] || []
    organization = conn.assigns.current_organization

    try do
      application = OAuth.get_application!(id, organization)

      if can_access_application_type?(scopes, application.application_type, :write) do
        case OAuth.delete_application(application) do
          {:ok, _application} ->
            # Log audit event
            AuditHelper.log_event_async(
              conn,
              :oauth_client_deleted,
              "oauth_application",
              application.id,
              "success",
              %{
                application_type: application.application_type,
                name: application.name
              }
            )

            send_resp(conn, :no_content, "")

          {:error, changeset} ->
            render_validation_errors(conn, changeset)
        end
      else
        render_error_response(
          conn,
          :forbidden,
          "insufficient_scope",
          "Requires #{scope_for_type(application.application_type, :write)} scope"
        )
      end
    rescue
      Ecto.NoResultsError ->
        render_error_response(
          conn,
          :not_found,
          "resource_not_found",
          "Application not found in organization"
        )
    end
  end

  @doc """
  POST /{org_slug}/api/applications/:id/regenerate-secret

  Generate a new client secret for the OAuth application.
  Requires applications:write for oauth2_app or management_app:write for
  management_api_app, and an administrator actor (see `create/1`).
  """
  def regenerate_secret(conn, %{"application_id" => id}) do
    case ensure_admin_actor(conn, "Only organization administrators may manage applications") do
      :ok ->
        regenerate_application_secret(conn, id)

      {:error, response} ->
        response
    end
  end

  defp regenerate_application_secret(conn, id) do
    scopes = conn.assigns[:current_scopes] || []
    organization = conn.assigns.current_organization

    try do
      application = OAuth.get_application!(id, organization)

      if can_access_application_type?(scopes, application.application_type, :write) do
        existing_scopes = OAuth.Application.scopes_list(application)

        case ensure_application_scope_entitlement(conn, %{}, existing_scopes) do
          :ok ->
            regenerate_secret_for_application(conn, application)

          {:error, response} ->
            response
        end
      else
        render_error_response(
          conn,
          :forbidden,
          "insufficient_scope",
          "Requires #{scope_for_type(application.application_type, :write)} scope"
        )
      end
    rescue
      Ecto.NoResultsError ->
        render_error_response(
          conn,
          :not_found,
          "resource_not_found",
          "Application not found in organization"
        )
    end
  end

  # Generate a new client secret for an application and return it in the
  # response (the only time the secret is shown). The caller has already
  # passed the admin-actor, application-type, and scope-entitlement gates, so
  # it holds every privileged scope the application carries and cannot mint a
  # token with broader authority than its own.
  defp regenerate_secret_for_application(conn, application) do
    new_secret = :crypto.strong_rand_bytes(32) |> Base.hex_encode32(case: :lower)

    case OAuth.regenerate_application_secret(application, new_secret) do
      {:ok, updated_application} ->
        # Log audit event
        AuditHelper.log_event_async(
          conn,
          :oauth_client_secret_regenerated,
          "oauth_application",
          updated_application.id,
          "success",
          %{
            application_type: updated_application.application_type,
            name: updated_application.name
          }
        )

        # Return the new secret in response (only time it's shown)
        application_with_secret =
          updated_application
          |> Map.from_struct()
          |> Map.put(:client_secret_display, new_secret)
          |> Map.put(:__struct__, Authify.OAuth.Application)

        render_api_response(conn, application_with_secret, resource_type: "application")

      {:error, changeset} ->
        render_validation_errors(conn, changeset)
    end
  end

  # Validates that the request body only contains the expected "application"
  # envelope and that it is present. Without this, misplaced body params (e.g. a
  # top-level "scopes") are silently dropped, and a missing envelope crashes with
  # a FunctionClauseError.
  #
  # Only the body is inspected (not merged query params) since this concerns
  # request payload shape. Returns error details in the same shape as
  # `render_validation_errors/2` (a map of field to a list of messages).
  defp validate_application_body(%Plug.Conn{} = conn) do
    body_params = conn.body_params

    unexpected =
      body_params
      |> Map.keys()
      |> Enum.reject(&(&1 in @allowed_body_params))
      |> Enum.sort()

    cond do
      !is_map(body_params["application"]) ->
        {:error, %{application: ["is required"]}}

      unexpected != [] ->
        {:error,
         %{
           unexpected_params: [
             "unexpected top-level parameters: #{Enum.join(unexpected, ", ")}"
           ]
         }}

      true ->
        :ok
    end
  end

  # The scopes an application will carry after an operation must be within the
  # caller's entitlements: a narrow-scoped PAT or service-account credential
  # must not be able to mint, re-scope, or leverage an application with
  # management scopes it does not hold itself. This is the application-side
  # analogue of the PAT scope-subset rule; full-authority session/JWT callers
  # hold every API scope, so the check passes for them naturally.
  #
  # The entitlement is evaluated against the *effective* resulting scopes: the
  # scopes requested by the operation when any are provided, otherwise the
  # application's existing scopes (an update changeset keeps existing scopes
  # when none are supplied or when they are blank). Checking the effective set
  # closes the gap where a narrow caller could otherwise retain or mint an
  # application's broader privileged scopes by omitting `scopes` on update, or
  # by regenerating the secret of an already-broader application.
  #
  # Only management and SCIM scopes are verified — those are the scopes that
  # grant management capabilities. Standard OAuth scopes (openid, profile,
  # email, ...) and org-defined custom scopes are not management capabilities
  # and are left to the changeset's validation.
  defp ensure_application_scope_entitlement(conn, application_params, existing_scopes) do
    requested = parse_assigned_scopes(application_params)
    effective = if requested == [], do: existing_scopes, else: requested

    privileged = Authify.Scopes.management_api_scopes() ++ Authify.Scopes.scim_scopes()
    provided = conn.assigns[:current_scopes] || []

    unauthorized =
      effective
      |> Enum.filter(&(&1 in privileged))
      |> Enum.reject(&scope_covered_by?(&1, provided))

    case unauthorized do
      [] ->
        :ok

      scopes ->
        {:error,
         render_error_response(
           conn,
           :forbidden,
           "insufficient_scope",
           "A credential cannot manage an application with scopes it does not hold",
           %{requested: scopes, provided: provided}
         )}
    end
  end

  # Scopes may be a space-separated string (API) or a list (form).
  defp parse_assigned_scopes(application_params) do
    case application_params["scopes"] do
      scopes when is_list(scopes) -> Enum.reject(scopes, &(&1 == ""))
      scopes when is_binary(scopes) -> scopes |> String.split(" ") |> Enum.reject(&(&1 == ""))
      _ -> []
    end
  end

  # A scope is covered when the caller holds it exactly, or holds the
  # matching :write scope (write implies read).
  defp scope_covered_by?(requested_scope, provided_scopes) do
    requested_scope in provided_scopes or
      (String.ends_with?(requested_scope, ":read") and
         String.replace_suffix(requested_scope, ":read", ":write") in provided_scopes)
  end

  # Log the creation audit event and render the created application. The
  # client secret is included in the creation response only.
  defp handle_application_created(conn, application) do
    AuditHelper.log_event_async(
      conn,
      :oauth_client_created,
      "oauth_application",
      application.id,
      "success",
      %{
        application_type: application.application_type,
        grant_types: application.grant_types,
        name: application.name
      }
    )

    application_with_secret =
      application
      |> Map.from_struct()
      |> Map.put(:client_secret_display, application.client_secret)
      |> Map.put(:__struct__, Authify.OAuth.Application)

    render_api_response(conn, application_with_secret,
      resource_type: "application",
      status: :created
    )
  end
end
