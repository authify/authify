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
    * `expose_in_claims` - whether the value is emitted as an OIDC claim
      (userinfo and ID token) when the client holds the `profile` scope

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
          expose_in_claims: boolean(),
          inserted_at: DateTime.t(),
          updated_at: DateTime.t()
        }

  schema "custom_attributes" do
    field :name, :string
    field :type, :string, default: "string"
    field :description, :string
    field :required, :boolean, default: false
    field :self_service, :boolean, default: false
    field :expose_in_claims, :boolean, default: false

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
  @optional_fields [:description, :required, :self_service, :expose_in_claims, :organization_id]

  @doc false
  def changeset(custom_attribute, attrs) do
    custom_attribute
    |> cast(attrs, @required_fields ++ @optional_fields)
    |> validate_required([:name, :type, :organization_id])
    |> validate_length(:name, min: 2, max: 64)
    |> validate_format(:name, ~r/^[a-z][a-z0-9_]*$/,
      message:
        "must start with a lowercase letter and contain only lowercase letters, numbers, and underscores"
    )
    |> validate_inclusion(:type, @types)
    |> validate_length(:description, max: 500)
    |> unique_constraint([:organization_id, :name],
      message: "a custom attribute with this name already exists in this organization",
      error_key: :name
    )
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
