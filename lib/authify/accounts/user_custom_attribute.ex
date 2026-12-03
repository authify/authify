defmodule Authify.Accounts.UserCustomAttribute do
  @moduledoc """
  A single user's value for an org-defined custom attribute.

  Values are stored as strings; type validation happens in
  `Authify.Accounts.CustomAttribute.validate_value/2` when values are written.
  """

  use Ecto.Schema
  import Ecto.Changeset

  alias Authify.Accounts.{CustomAttribute, User}

  @type t :: %__MODULE__{
          id: integer(),
          user_id: integer(),
          custom_attribute_id: integer(),
          value: String.t() | nil,
          user: User.t() | nil,
          custom_attribute: CustomAttribute.t() | nil,
          inserted_at: DateTime.t(),
          updated_at: DateTime.t()
        }

  schema "user_custom_attributes" do
    field :value, :string

    belongs_to :user, User
    belongs_to :custom_attribute, CustomAttribute

    timestamps(type: :utc_datetime)
  end

  @doc false
  def changeset(user_custom_attribute, attrs) do
    user_custom_attribute
    |> cast(attrs, [:value, :user_id, :custom_attribute_id])
    |> validate_required([:user_id, :custom_attribute_id])
    |> foreign_key_constraint(:user_id)
    |> foreign_key_constraint(:custom_attribute_id)
    |> unique_constraint([:user_id, :custom_attribute_id])
  end

  @doc """
  Builds a changeset for a value write, validating the value against the
  custom attribute definition's type.

  Returns `{:ok, normalized_value}` when the value is valid (normalized to a
  string, or `nil` when empty), or `{:error, message}`.
  """
  def validate_value(%CustomAttribute{} = custom_attribute, value) do
    CustomAttribute.validate_value(custom_attribute, value)
  end
end
