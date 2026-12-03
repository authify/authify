defmodule Authify.Repo.Migrations.CreateCustomAttributes do
  use Ecto.Migration

  def change do
    create table(:custom_attributes) do
      add :organization_id, references(:organizations, on_delete: :delete_all), null: false
      add :name, :string, null: false
      add :type, :string, null: false, default: "string"
      add :description, :text
      add :required, :boolean, default: false, null: false
      add :self_service, :boolean, default: false, null: false
      # OIDC scope that gates emission of this attribute as a claim.
      # Nullable: when unset, the attribute is never emitted as a claim.
      add :claim_scope, :string

      timestamps(type: :utc_datetime)
    end

    # Uniqueness per organization and the primary definition lookup.
    create unique_index(:custom_attributes, [:organization_id, :name])
    # Claim emission queries filter by organization and scope.
    create index(:custom_attributes, [:organization_id, :claim_scope])

    create table(:user_custom_attributes) do
      add :user_id, references(:users, on_delete: :delete_all), null: false

      add :custom_attribute_id, references(:custom_attributes, on_delete: :delete_all),
        null: false

      add :value, :string

      timestamps(type: :utc_datetime)
    end

    # One stored value per (user, attribute) pair; also covers the per-user
    # upsert/delete path (leftmost column).
    create unique_index(:user_custom_attributes, [:user_id, :custom_attribute_id])
    # Search by attribute + value.
    create index(:user_custom_attributes, [:custom_attribute_id, :value])
  end
end
