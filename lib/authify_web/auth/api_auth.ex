defmodule AuthifyWeb.Auth.APIAuth do
  @moduledoc """
  Authentication and authorization for Management API.

  Supports multiple authentication methods:
  - Bearer tokens (OAuth access tokens)
  - API keys (for service accounts)
  - Session-based auth (for web app integration)
  """

  import Plug.Conn
  import Phoenix.Controller

  alias Authify.Guardian

  def init(opts), do: opts

  def call(conn, opts) do
    required_scopes = opts[:require_scopes] || []

    # In test environment, check if API auth is already set up
    if Application.get_env(:authify, :env) == :test && conn.assigns[:api_authenticated] do
      conn
    else
      case authenticate_request(conn) do
        {:ok, actor, organization, scopes, actor_info} ->
          conn =
            conn
            |> assign(:current_user, actor)
            |> assign(:current_organization, organization)
            |> assign(:current_scopes, scopes || [])
            |> assign(:api_authenticated, true)
            |> assign_actor_info(actor_info)

          # Check if required scopes are present
          if required_scopes == [] or has_required_scopes?(scopes, required_scopes) do
            conn
          else
            conn
            |> put_status(:forbidden)
            |> json(%{
              error: %{
                type: "insufficient_scope",
                message: "Insufficient scope to access this resource",
                details: %{
                  required: required_scopes,
                  provided: scopes || []
                }
              },
              links: %{
                documentation: "/developers/scopes"
              }
            })
            |> halt()
          end

        {:error, reason} ->
          conn
          |> put_status(:unauthorized)
          |> json(%{
            error: %{
              type: "authentication_required",
              message: "Authentication required to access this resource",
              details: reason
            },
            links: %{
              documentation: "/developers/authentication"
            }
          })
          |> halt()
      end
    end
  end

  defp authenticate_request(conn) do
    # Get the organization from the URL (set by OrganizationPlug)
    url_organization = conn.assigns[:current_organization]

    cond do
      # Try Bearer token authentication first
      bearer_token = get_bearer_token(conn) ->
        case authenticate_bearer_token(bearer_token) do
          {:ok, actor, token_organization, scopes, actor_info} ->
            # Validate token's organization matches URL organization
            if url_organization && token_organization.id == url_organization.id do
              {:ok, actor, token_organization, scopes, actor_info}
            else
              {:error, "Token organization mismatch"}
            end

          error ->
            error
        end

      # Fall back to session authentication for web app integration
      Guardian.Plug.current_resource(conn) ->
        user = Guardian.Plug.current_resource(conn)
        organization = url_organization

        if user && organization && session_organization_allowed?(user, organization) do
          # Session authentication grants every management API, PAT, and SCIM scope.
          all_scopes = default_api_scopes()

          actor_info = %{type: :user, user: user}
          {:ok, user, organization, all_scopes, actor_info}
        else
          {:error, "Invalid session state"}
        end

      true ->
        {:error, "No authentication provided"}
    end
  end

  # A session is valid for the user's own organization and — mirroring the web
  # application's organization switching — for any organization when the user
  # is a global administrator. `Guardian.Plug.current_resource/1` loads the
  # user with the organization preloaded, which `User.global_admin?/1` needs.
  defp session_organization_allowed?(user, organization) do
    user.organization_id == organization.id or Authify.Accounts.User.global_admin?(user)
  end

  defp get_bearer_token(conn) do
    case get_req_header(conn, "authorization") do
      ["Bearer " <> token] -> token
      _ -> nil
    end
  end

  defp authenticate_bearer_token(token) do
    # Try Personal Access Token first (they have 'authify_pat_' prefix)
    if String.starts_with?(token, "authify_pat_") do
      case authenticate_personal_access_token(token) do
        {:ok, pat} ->
          actor_info = %{
            type: :user,
            user: pat.user,
            token: token,
            token_type: :personal_access_token,
            # The ID of the authenticated PAT. Controllers use it to tell a
            # PAT apart from a token it is acting on, without re-hashing the
            # bearer value.
            pat_id: pat.id
          }

          {:ok, pat.user, pat.organization, Authify.Accounts.PersonalAccessToken.scopes_list(pat),
           actor_info}

        {:error, _reason} ->
          {:error, "Invalid or expired personal access token"}
      end
    else
      # Try OAuth access token
      case validate_oauth_access_token(token) do
        {:ok, actor, organization, scopes, actor_info} ->
          {:ok, actor, organization, scopes, actor_info}

        {:error, _oauth_error} ->
          # Fall back to Guardian JWT validation
          case Guardian.decode_and_verify(token) do
            {:ok, %{"sub" => user_id, "org" => org_id}} ->
              user = Authify.Accounts.get_user!(user_id)
              organization = Authify.Accounts.get_organization!(org_id)

              # Guardian JWT gets every management API, PAT, and SCIM scope
              all_scopes = default_api_scopes()

              actor_info = %{type: :user, user: user, token: token, token_type: :guardian_jwt}
              {:ok, user, organization, all_scopes, actor_info}

            {:error, _reason} ->
              {:error, "Invalid or expired token"}
          end
      end
    end
  rescue
    _ ->
      {:error, "Invalid token format"}
  end

  defp authenticate_personal_access_token(token) do
    Authify.PersonalAccessTokens.authenticate_personal_access_token(token)
  end

  # Session and Guardian JWT authentication are trusted first-party credentials,
  # so they receive the full set of API scopes rather than a stale hard-coded list.
  defp default_api_scopes do
    Authify.Scopes.management_api_scopes() ++
      Authify.Scopes.pat_only_scopes() ++
      Authify.Scopes.scim_scopes()
  end

  defp validate_oauth_access_token(token) do
    case Authify.OAuth.get_access_token(token) do
      nil ->
        {:error, "Token not found"}

      access_token ->
        # Check if token is expired
        if DateTime.compare(access_token.expires_at, DateTime.utc_now()) == :lt do
          {:error, "Token expired"}
        else
          # Check if token is revoked
          if access_token.revoked_at do
            {:error, "Token revoked"}
          else
            # Load the application and organization
            application = Authify.OAuth.get_application!(access_token.application_id)
            organization = Authify.Accounts.get_organization!(application.organization_id)

            # Parse scopes from the access token
            scopes = String.split(access_token.scopes, " ") |> Enum.reject(&(&1 == ""))

            # For client credentials flow, user_id is nil
            if access_token.user_id do
              # User-bound token (authorization code flow)
              user = Authify.Accounts.get_user!(access_token.user_id)

              actor_info = %{
                type: :user,
                user: user,
                token: token,
                token_type: :oauth_access_token,
                application: application,
                access_token: access_token
              }

              {:ok, user, organization, scopes, actor_info}
            else
              # Service account token (client credentials flow)
              # Create a virtual user for backwards compatibility
              service_user = %{
                id: nil,
                email: "service@#{application.name}",
                first_name: "Service",
                last_name: "Account",
                service_account: true,
                application_id: application.id
              }

              actor_info = %{
                type: :application,
                application: application,
                token: token,
                token_type: :oauth_access_token,
                access_token: access_token
              }

              {:ok, service_user, organization, scopes, actor_info}
            end
          end
        end
    end
  rescue
    _ ->
      {:error, "Database error during token validation"}
  end

  defp has_required_scopes?(user_scopes, required_scopes) do
    required_scopes
    |> Enum.all?(fn required_scope ->
      Enum.any?(user_scopes, fn user_scope ->
        scope_matches?(user_scope, required_scope)
      end)
    end)
  end

  defp scope_matches?(user_scope, required_scope) do
    # Exact match
    # Wildcard write includes read (e.g., "users:write" includes "users:read")
    user_scope == required_scope or
      (String.ends_with?(user_scope, ":write") and
         String.replace_suffix(user_scope, ":write", ":read") == required_scope)
  end

  defp assign_actor_info(conn, %{type: :user} = actor_info) do
    # For user actors, keep backwards compatibility.
    #
    # :current_pat_id is nil for session and Guardian JWT actors, whose
    # actor_info has no :pat_id. Only a PAT request carries it, so a controller
    # can flag a token that acts on itself.
    conn
    |> assign(:actor_type, :user)
    |> assign(:current_token, actor_info[:token])
    |> assign(:token_type, actor_info[:token_type])
    |> assign(:current_pat_id, actor_info[:pat_id])
  end

  defp assign_actor_info(conn, %{type: :application} = actor_info) do
    # For application actors (service accounts), set current_application
    conn
    |> assign(:actor_type, :application)
    |> assign(:current_application, actor_info.application)
    |> assign(:current_token, actor_info.token)
    |> assign(:token_type, actor_info.token_type)
    |> assign(:access_token, actor_info[:access_token])
  end
end
