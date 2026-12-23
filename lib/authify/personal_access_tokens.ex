defmodule Authify.PersonalAccessTokens do
  @moduledoc """
  Context for managing personal access tokens.
  """

  import Ecto.Query, warn: false

  alias Authify.Accounts.PersonalAccessToken
  alias Authify.Accounts.User
  alias Authify.Repo

  # Scopes every user may grant in a personal access token, regardless of
  # role: self-service profile access only.
  @self_service_scopes ["profile:read", "profile:write"]

  @doc """
  Returns the personal access token scopes a user is entitled to grant when
  minting a new token.

  Organization administrators may grant any valid PAT scope. Every other user
  may grant only the self-service profile scopes, so a token can never exceed
  the privileges of its creator.
  """
  def allowed_creation_scopes(%User{organization_id: nil}), do: @self_service_scopes

  def allowed_creation_scopes(%User{} = user) do
    if User.admin?(user, user.organization_id) do
      Authify.Scopes.pat_scopes()
    else
      @self_service_scopes
    end
  end

  @doc """
  Checks that every scope in `requested_scopes` is one the user may grant in
  a new personal access token (see `allowed_creation_scopes/1`).

  Unknown scope names are ignored here and left to the changeset's validation
  so callers receive a standard validation response for them. Returns `:ok`
  or `{:error, unauthorized_scopes}` listing the known scopes the user may
  not grant.
  """
  def check_creation_scopes(%User{} = user, requested_scopes) when is_list(requested_scopes) do
    valid_scopes = PersonalAccessToken.valid_scopes()
    allowed = allowed_creation_scopes(user)

    unauthorized =
      requested_scopes
      |> Enum.filter(&(&1 in valid_scopes))
      |> Enum.reject(&(&1 in allowed))

    if unauthorized == [] do
      :ok
    else
      {:error, unauthorized}
    end
  end

  @doc """
  Creates a personal access token for a user.
  """
  def create_personal_access_token(user, organization, attrs) do
    %PersonalAccessToken{}
    |> PersonalAccessToken.changeset(
      attrs
      |> Map.put("user_id", user.id)
      |> Map.put("organization_id", organization.id)
    )
    |> Repo.insert()
  end

  @doc """
  Lists personal access tokens for a user.
  """
  def list_personal_access_tokens(user) do
    from(p in PersonalAccessToken,
      where: p.user_id == ^user.id,
      order_by: [desc: p.inserted_at]
    )
    |> Repo.all()
    |> Repo.preload(:scopes)
  end

  @doc """
  Lists personal access tokens for an organization.

  Pass `user_id: id` to restrict the results to a single user's tokens.
  """
  def list_personal_access_tokens_in_organization(organization, opts \\ []) do
    query =
      from(p in PersonalAccessToken,
        where: p.organization_id == ^organization.id,
        order_by: [desc: p.inserted_at]
      )

    query =
      case Keyword.get(opts, :user_id) do
        nil -> query
        user_id -> from(p in query, where: p.user_id == ^user_id)
      end

    query
    |> Repo.all()
    |> Repo.preload(:scopes)
  end

  @doc """
  Gets a personal access token for a user.
  """
  def get_personal_access_token!(id, user) do
    from(p in PersonalAccessToken,
      where: p.id == ^id and p.user_id == ^user.id
    )
    |> Repo.one!()
  end

  @doc """
  Gets a personal access token by ID, scoped to an organization.

  Returns `nil` when the token does not exist in the organization.
  """
  def get_personal_access_token_in_organization(id, organization) do
    from(p in PersonalAccessToken,
      where: p.id == ^id and p.organization_id == ^organization.id,
      preload: [:scopes]
    )
    |> Repo.one()
  end

  @doc """
  Deletes a personal access token.
  """
  def delete_personal_access_token(token) do
    Repo.delete(token)
  end

  @doc """
  Changes a personal access token.
  """
  def change_personal_access_token(token, attrs \\ %{}) do
    PersonalAccessToken.changeset(token, attrs)
  end

  @doc """
  Authenticates a personal access token.

  Hashes the provided token and verifies it against stored hashes in the database.
  """
  def authenticate_personal_access_token(token_string) do
    case String.split(token_string, "_", parts: 3) do
      ["authify", "pat", _token] ->
        # Hash the incoming token
        token_hash = PersonalAccessToken.hash_token(token_string)

        # Query for the token by hash
        from(p in PersonalAccessToken,
          where:
            p.token == ^token_hash and
              p.is_active == true and
              (is_nil(p.expires_at) or p.expires_at > ^DateTime.utc_now()),
          preload: [:user, :organization, :scopes]
        )
        |> Repo.one()
        |> case do
          nil ->
            {:error, :invalid_token}

          token ->
            # Update last_used_at
            update_token_last_used(token)
            {:ok, token}
        end

      _ ->
        {:error, :invalid_token}
    end
  end

  @doc """
  Deactivates all of a user's personal access tokens in a single pass.

  Sets `is_active` to `false` for every active token owned by the user so that
  the Management API credentials can no longer be used. Intended to be run when
  a user's password is changed or reset. Returns the number of tokens
  deactivated.
  """
  def revoke_all_for_user(%Authify.Accounts.User{id: user_id}) do
    Repo.update_all(
      from(p in PersonalAccessToken,
        where: p.user_id == ^user_id and p.is_active == true
      ),
      set: [is_active: false]
    )
    |> elem(0)
  end

  defp update_token_last_used(token) do
    token
    |> Ecto.Changeset.change(last_used_at: DateTime.utc_now() |> DateTime.truncate(:second))
    |> Repo.update()
  end
end
