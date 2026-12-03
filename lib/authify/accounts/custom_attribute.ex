defmodule Authify.Accounts.CustomAttribute do
  @moduledoc """
  Schema for org-defined custom attributes.

  Custom attributes are per-organization definitions of extra user profile
  fields (e.g. employee ID, department, location). Each definition carries:

    * `name` - a stable identifier (lowercase snake_case) used in SAML
      attribute templates (`{{name}}`) and OIDC claim emission
    * `type` - `"string"`, `"integer"`, `"boolean"`, or `"date"`
    * `required` - whether every user in the organization must set a value
    * `self_service` - whether users may edit their own value in the profile page
    * `claim_scope` - the OIDC scope that gates emission of this attribute
      as a claim (userinfo and ID token). Nullable: when unset, the value is
      never emitted as a claim

  Values are stored per user in `Authify.Accounts.UserCustomAttribute`.
  """

  use Ecto.Schema
  import Ecto.Changeset

  alias Authify.Accounts.{Organization, UserCustomAttribute}

  @types ~w(string integer boolean date)

  @type t :: %__MODULE__{
          id: integer(),
          organization_id: integer(),
          name: String.t(),
          type: String.t(),
          description: String.t() | nil,
          required: boolean(),
          self_service: boolean(),
          claim_scope: String.t() | nil,
          inserted_at: DateTime.t(),
          updated_at: DateTime.t()
        }

  schema "custom_attributes" do
    field :name, :string
    field :type, :string, default: "string"
    field :description, :string
    field :required, :boolean, default: false
    field :self_service, :boolean, default: false
    field :claim_scope, :string

    belongs_to :organization, Organization
    has_many :user_custom_attributes, UserCustomAttribute

    timestamps(type: :utc_datetime)
  end

  @doc "Valid attribute types, in display order."
  def types, do: @types

  @doc "Human-readable label for an attribute type."
  def type_label("string"), do: "Text"
  def type_label("integer"), do: "Number"
  def type_label("boolean"), do: "True/False"
  def type_label("date"), do: "Date"
  def type_label(_), do: "Text"

  @required_fields [:name, :type]
  @optional_fields [:description, :required, :self_service, :claim_scope, :organization_id]

  @doc false
  def changeset(custom_attribute, attrs) do
    custom_attribute
    |> cast(attrs, @required_fields ++ @optional_fields)
    |> normalize_claim_scope()
    |> validate_required([:name, :type, :organization_id])
    |> validate_length(:name, min: 2, max: 64)
    |> validate_format(:name, ~r/^[a-z][a-z0-9_]*$/,
      message:
        "must start with a lowercase letter and contain only lowercase letters, numbers, and underscores"
    )
    |> validate_inclusion(:type, @types)
    |> validate_length(:description, max: 500)
    |> validate_format(:claim_scope, ~r/^[a-z0-9_]{2,256}$/,
      message: "must be 2-256 lowercase letters, numbers, or underscores"
    )
    |> validate_known_claim_scope()
    |> unique_constraint([:organization_id, :name],
      message: "a custom attribute with this name already exists in this organization",
      error_key: :name
    )
  end

  # The claim scope must name a scope that clients can actually request:
  # a built-in OAuth scope or an org-defined custom scope. Otherwise the
  # attribute could never be emitted, which is the broken state described in
  # issue #314.
  defp validate_known_claim_scope(changeset) do
    case get_field(changeset, :claim_scope) do
      nil ->
        changeset

      scope ->
        # Skip the known-scope check when the format itself is invalid so the
        # user sees a single, actionable error for the field.
        if Regex.match?(~r/^[a-z0-9_]{2,256}$/, scope) do
          org_id = get_field(changeset, :organization_id)

          custom_scopes =
            if org_id, do: Authify.Accounts.list_custom_scope_names(org_id), else: []

          known = Authify.Scopes.oauth_scopes() ++ custom_scopes

          if scope in known do
            changeset
          else
            add_error(changeset, :claim_scope, "is not a known scope for this organization")
          end
        else
          changeset
        end
    end
  end

  # Blank claim scope input means "not emitted" — normalize to nil.
  defp normalize_claim_scope(changeset) do
    case get_change(changeset, :claim_scope) do
      nil -> changeset
      "" -> put_change(changeset, :claim_scope, nil)
      scope -> put_change(changeset, :claim_scope, String.trim(scope))
    end
  end

  @doc """
  Validates a raw value against the definition's type.

  Returns `{:ok, normalized_value}` or `{:error, message}`. Normalized values are
  stored as strings (e.g. integers as `"42"`, booleans as `"true"`/`"false"`,
  dates as `"2026-12-02"`).
  """
  def validate_value(%__MODULE__{type: type}, value) do
    trimmed = value |> to_string() |> String.trim()

    if trimmed == "" do
      {:ok, nil}
    else
      validate_by_type(type, trimmed)
    end
  end

  defp validate_by_type("string", trimmed), do: {:ok, trimmed}

  defp validate_by_type("integer", trimmed) do
    case Integer.parse(trimmed) do
      {int, ""} -> {:ok, Integer.to_string(int)}
      _ -> {:error, "must be a whole number"}
    end
  end

  defp validate_by_type("boolean", trimmed) do
    case String.downcase(trimmed) do
      v when v in ["true", "t", "1", "yes", "y", "on"] -> {:ok, "true"}
      v when v in ["false", "f", "0", "no", "n", "off"] -> {:ok, "false"}
      _ -> {:error, "must be true or false"}
    end
  end

  defp validate_by_type("date", trimmed) do
    case Date.from_iso8601(trimmed) do
      {:ok, date} -> {:ok, Date.to_iso8601(date)}
      {:error, _} -> {:error, "must be a valid date (YYYY-MM-DD)"}
    end
  end

  defp validate_by_type(_type, _trimmed), do: {:error, "unsupported type"}

  @doc """
  Formats a stored value for display.

  Returns `nil` when the value is empty.
  """
  def format_value(%__MODULE__{type: type}, value) do
    case value do
      nil ->
        nil

      "" ->
        nil

      v ->
        case type do
          "boolean" -> if v == "true", do: "Yes", else: "No"
          "date" -> format_date(v)
          _ -> v
        end
    end
  end

  defp format_date(value) do
    case Date.from_iso8601(value) do
      {:ok, date} ->
        Calendar.strftime(date, "%B %d, %Y")

      _ ->
        value
    end
  end
end
