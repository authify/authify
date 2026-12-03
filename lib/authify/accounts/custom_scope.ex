defmodule Authify.Accounts.CustomScope do
  @moduledoc """
  Schema for org-defined custom scopes.

  Custom scopes are per-organization definitions of OAuth2/OIDC scopes that
  an organization admin can request on behalf of their applications. They are
  distinct from the built-in scopes (`Authify.Scopes`) and are used to gate
  custom attribute claims: an attribute is emitted as an OIDC claim when the
  client holds the attribute's configured `claim_scope`, and a custom scope is
  requestable end to end (application registration, request validation,
  consent screen, and OIDC discovery) so that custom attributes can surface.

  Custom scopes are OAuth-only: they do not apply to Personal Access Tokens or
  Management API applications, which keep the built-in scope sets.

    * `name` - a stable identifier (lowercase, e.g. `employee_extended_info`)
      that is used in application registration and request validation
    * `description` - human-readable explanation shown on the consent screen
      when a client requests this scope
  """

  use Ecto.Schema
  import Ecto.Changeset

  alias Authify.Accounts.Organization

  @format_regex ~r/^[a-z0-9_]{2,256}$/

  @type t :: %__MODULE__{
          id: integer(),
          organization_id: integer(),
          name: String.t(),
          description: String.t() | nil,
          inserted_at: DateTime.t(),
          updated_at: DateTime.t()
        }

  schema "custom_scopes" do
    field :name, :string
    field :description, :string

    belongs_to :organization, Organization

    timestamps(type: :utc_datetime)
  end

  @required_fields [:name, :organization_id]
  @optional_fields [:description]

  @doc false
  def changeset(custom_scope, attrs) do
    custom_scope
    |> cast(attrs, @required_fields ++ @optional_fields)
    |> validate_required(@required_fields)
    |> validate_length(:name, min: 2, max: 256)
    |> validate_format(:name, @format_regex,
      message: "must be 2-256 lowercase letters, numbers, or underscores"
    )
    |> validate_length(:description, max: 500)
    |> validate_not_builtin()
    |> unique_constraint([:organization_id, :name],
      message: "a custom scope with this name already exists in this organization",
      error_key: :name
    )
  end

  # Custom scopes must not shadow a built-in scope: a scope named like a
  # built-in would be ambiguous (the built-in emission path would match it).
  defp validate_not_builtin(changeset) do
    case get_field(changeset, :name) do
      nil ->
        changeset

      name ->
        if name in Authify.Scopes.all_valid_scopes() do
          add_error(changeset, :name, "is reserved by a built-in scope")
        else
          changeset
        end
    end
  end
end
