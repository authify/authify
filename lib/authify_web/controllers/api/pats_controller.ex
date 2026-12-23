defmodule AuthifyWeb.API.PatsController do
  @moduledoc """
  Management API endpoints for personal access token lifecycle management.

  Personal access tokens are self-sovereign credentials: only the owner can
  create one, using the `profile:write` scope. A created token can only grant
  scopes its creator holds (for PAT callers) and is entitled to grant for its
  role (for every user caller), so a token never exceeds its creator's
  privileges. Organization administrators may list (metadata only) and revoke
  other users' tokens in their organization with the `users:read` and
  `users:write` scopes.

  Token values are only returned once, in the create response.
  """

  use AuthifyWeb.API.BaseController

  alias Authify.Accounts
  alias Authify.Accounts.PersonalAccessToken
  alias Authify.PersonalAccessTokens
  alias AuthifyWeb.Helpers.AuditHelper

  @create_param_keys ~w(name description expires_at scopes)

  @doc """
  GET /{org_slug}/api/pats

  Lists the current user's personal access tokens. Administrators may pass a
  `user_id` query parameter to list another user's tokens.
  """
  def index(conn, params) do
    organization = conn.assigns.current_organization
    current_user = conn.assigns[:current_user]

    case parse_user_id(params["user_id"]) do
      nil ->
        list_own_tokens(conn, current_user)

      {:ok, user_id} ->
        list_user_tokens(conn, organization, current_user, user_id)

      :error ->
        render_error_response(
          conn,
          :bad_request,
          "invalid_request",
          "user_id must be an integer"
        )
    end
  end

  @doc """
  POST /{org_slug}/api/pats

  Creates a personal access token for the authenticated user. Only the token
  owner may create a token; administrators and application credentials cannot
  create tokens for other users.
  """
  def create(conn, %{"personal_access_token" => params}) do
    organization = conn.assigns.current_organization
    current_user = conn.assigns[:current_user]
    scopes = requested_scopes(params)

    with :ok <- ensure_self_service_identity(conn, current_user, params["user_id"]),
         :ok <- ensure_scope(conn, "profile:write"),
         :ok <- ensure_scope_subset(conn, scopes),
         :ok <- ensure_creator_scope_entitlement(conn, current_user, scopes),
         {:ok, pat} <-
           PersonalAccessTokens.create_personal_access_token(
             current_user,
             organization,
             build_attrs(params)
           ) do
      pat = Authify.Repo.preload(pat, :scopes)

      AuditHelper.log_personal_access_token_event(
        conn,
        :personal_access_token_created,
        pat,
        extra_metadata: %{"source" => "api"}
      )

      render_api_response(conn, token_resource(pat, include_token: true),
        resource_type: "personal_access_token",
        status: :created
      )
    else
      {:error, %Ecto.Changeset{} = changeset} ->
        AuditHelper.log_personal_access_token_failure(
          conn,
          :personal_access_token_created,
          changeset,
          extra_metadata: %{"source" => "api"}
        )

        render_validation_errors(conn, changeset)

      {:error, response} ->
        response
    end
  end

  def create(conn, _params) do
    render_error_response(
      conn,
      :bad_request,
      "invalid_request",
      "Request must include personal_access_token parameters"
    )
  end

  @doc """
  DELETE /{org_slug}/api/pats/:id

  Revokes a personal access token. Users may revoke their own tokens;
  administrators may revoke tokens belonging to other users in the organization.
  """
  def delete(conn, %{"id" => id}) do
    organization = conn.assigns.current_organization
    current_user = conn.assigns[:current_user]

    case PersonalAccessTokens.get_personal_access_token_in_organization(id, organization) do
      nil ->
        render_error_response(
          conn,
          :not_found,
          "resource_not_found",
          "Personal access token not found in organization"
        )

      token ->
        case ensure_not_self_revocation(conn, token) do
          :ok ->
            if current_user && token.user_id == Map.get(current_user, :id) do
              case ensure_scope(conn, "profile:write") do
                :ok -> delete_token(conn, token, :self)
                {:error, response} -> response
              end
            else
              with :ok <- ensure_scope(conn, "users:write"),
                   {:ok, _target_user} <-
                     fetch_user_in_organization(conn, organization, token.user_id),
                   :ok <-
                     ensure_admin_actor(
                       conn,
                       "Only organization administrators may manage tokens for other users"
                     ) do
                delete_token(conn, token, :admin)
              else
                {:error, response} -> response
              end
            end

          {:error, response} ->
            response
        end
    end
  end

  defp list_own_tokens(conn, %{id: id} = current_user) when not is_nil(id) do
    case ensure_scope(conn, "profile:read") do
      :ok ->
        current_user
        |> PersonalAccessTokens.list_personal_access_tokens()
        |> render_tokens(conn)

      {:error, response} ->
        response
    end
  end

  defp list_own_tokens(conn, _current_user) do
    render_error_response(
      conn,
      :bad_request,
      "invalid_request",
      "user_id is required when authenticating as an application"
    )
  end

  defp list_user_tokens(conn, organization, current_user, user_id) do
    if current_user && Map.get(current_user, :id) == user_id do
      list_own_tokens(conn, current_user)
    else
      with :ok <- ensure_scope(conn, "users:read"),
           {:ok, target_user} <- fetch_user_in_organization(conn, organization, user_id),
           :ok <-
             ensure_admin_actor(
               conn,
               "Only organization administrators may manage tokens for other users"
             ) do
        organization
        |> PersonalAccessTokens.list_personal_access_tokens_in_organization(
          user_id: target_user.id
        )
        |> render_tokens(conn)
      else
        {:error, response} -> response
      end
    end
  end

  defp render_tokens(tokens, conn) do
    render_collection_response(conn, Enum.map(tokens, &token_resource/1),
      resource_type: "personal_access_token"
    )
  end

  defp delete_token(conn, token, mode) do
    case PersonalAccessTokens.delete_personal_access_token(token) do
      {:ok, _deleted_token} ->
        AuditHelper.log_personal_access_token_event(
          conn,
          :personal_access_token_deleted,
          token,
          extra_metadata: audit_metadata(mode)
        )

        conn
        |> put_status(:no_content)
        |> json(%{})

      {:error, %Ecto.Changeset{} = changeset} ->
        render_validation_errors(conn, changeset)
    end
  end

  # A personal access token cannot revoke itself. The request is already
  # authenticated by the active token, so a self-revocation would invalidate a
  # credential before its caller can make or verify a replacement. This also
  # blocks an administrator from revoking their own active PAT while acting
  # through it.
  #
  # The check uses the :current_pat_id that APIAuth sets for PAT requests.
  # Session and Guardian JWT actors never set it, so their revocations always
  # pass. We compare the active token's ID, never the plaintext secret.
  defp ensure_not_self_revocation(conn, token) do
    if conn.assigns[:token_type] == :personal_access_token &&
         conn.assigns[:current_pat_id] == token.id do
      {:error,
       render_error_response(
         conn,
         :conflict,
         "invalid_operation",
         "The active personal access token cannot revoke itself"
       )}
    else
      :ok
    end
  end

  # PATs are self-sovereign: only the owner may create one. The endpoint does
  # not accept a target user, and application credentials have no user identity
  # that could own a token.
  defp ensure_self_service_identity(conn, current_user, user_id_param) do
    cond do
      user_id_param not in [nil, ""] ->
        {:error,
         render_error_response(
           conn,
           :forbidden,
           "insufficient_permissions",
           "Personal access tokens can only be created for the authenticated user"
         )}

      is_nil(current_user) or is_nil(Map.get(current_user, :id)) ->
        {:error,
         render_error_response(
           conn,
           :forbidden,
           "insufficient_permissions",
           "Application credentials cannot create personal access tokens"
         )}

      true ->
        :ok
    end
  end

  # A caller may only mint tokens with scopes it already holds. Otherwise a
  # narrowly scoped token could escalate its own privileges. Session and JWT
  # callers hold every API scope, so this is effectively a PAT constraint.
  #
  # Invalid scope names are left to the changeset so the caller receives a
  # standard 422 validation response instead of a scope error.
  defp ensure_scope_subset(conn, requested_scopes) do
    valid_scopes = PersonalAccessToken.valid_scopes()
    invalid_scopes = Enum.reject(requested_scopes, &(&1 in valid_scopes))

    if invalid_scopes == [] do
      provided_scopes = conn.assigns[:current_scopes] || []
      unauthorized = Enum.reject(requested_scopes, &scope_covered_by?(&1, provided_scopes))

      case unauthorized do
        [] ->
          :ok

        scopes ->
          {:error,
           render_error_response(
             conn,
             :forbidden,
             "insufficient_scope",
             "A personal access token cannot grant scopes it does not have",
             %{requested: scopes, provided: provided_scopes}
           )}
      end
    else
      :ok
    end
  end

  defp scope_covered_by?(requested_scope, provided_scopes) do
    requested_scope in provided_scopes or
      (String.ends_with?(requested_scope, ":read") and
         String.replace_suffix(requested_scope, ":read", ":write") in provided_scopes)
  end

  # A user actor may only mint tokens with scopes their role entitles them
  # to, on top of the token-scope subset rule above. Session and JWT callers
  # hold every API scope, so without this check a non-admin could escalate
  # through them; the entitlement is role-derived (see
  # Authify.PersonalAccessTokens.allowed_creation_scopes/1).
  #
  # Unknown scope names are left to the changeset, as in ensure_scope_subset.
  defp ensure_creator_scope_entitlement(conn, current_user, requested_scopes) do
    case PersonalAccessTokens.check_creation_scopes(current_user, requested_scopes) do
      :ok ->
        :ok

      {:error, unauthorized} ->
        {:error,
         render_error_response(
           conn,
           :forbidden,
           "insufficient_scope",
           "A personal access token cannot grant scopes its creator does not hold",
           %{
             requested: unauthorized,
             provided: PersonalAccessTokens.allowed_creation_scopes(current_user)
           }
         )}
    end
  end

  defp fetch_user_in_organization(conn, organization, user_id) do
    case Accounts.get_user_in_organization(user_id, organization.id) do
      nil ->
        {:error,
         render_error_response(
           conn,
           :not_found,
           "resource_not_found",
           "User not found in organization"
         )}

      user ->
        {:ok, user}
    end
  end

  defp build_attrs(params) do
    params
    |> Map.take(@create_param_keys)
    |> Map.put("scopes", requested_scopes(params))
  end

  defp requested_scopes(params) do
    case params["scopes"] do
      scopes when is_list(scopes) ->
        Enum.reject(scopes, &(&1 in [nil, ""]))

      scopes when is_binary(scopes) ->
        scopes
        |> String.split(" ")
        |> Enum.reject(&(&1 == ""))

      _ ->
        []
    end
  end

  defp parse_user_id(nil), do: nil
  defp parse_user_id(id) when is_integer(id), do: {:ok, id}

  defp parse_user_id(id) when is_binary(id) do
    case Integer.parse(id) do
      {value, ""} -> {:ok, value}
      _ -> :error
    end
  end

  defp parse_user_id(_id), do: :error

  defp token_resource(token, opts \\ []) do
    resource = %{
      id: token.id,
      user_id: token.user_id,
      organization_id: token.organization_id,
      name: token.name,
      description: token.description,
      scopes: PersonalAccessToken.scopes_list(token),
      expires_at: token.expires_at,
      last_used_at: token.last_used_at,
      is_active: token.is_active,
      inserted_at: token.inserted_at,
      updated_at: token.updated_at
    }

    if opts[:include_token] do
      Map.put(resource, :token, token.plaintext_token)
    else
      resource
    end
  end

  defp audit_metadata(:self), do: %{"source" => "api"}
  defp audit_metadata(:admin), do: %{"source" => "api", "admin_managed" => true}
end
