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
      add :expose_in_claims, :boolean, default: false, null: false

      timestamps(type: :utc_datetime)
    end

    create unique_index(:custom_attributes, [:organization_id, :name])
    create index(:custom_attributes, [:organization_id])

    create table(:user_custom_attributes) do
      add :user_id, references(:users, on_delete: :delete_all), null: false

      add :custom_attribute_id, references(:custom_attributes, on_delete: :delete_all),
        null: false

      add :value, :string

      timestamps(type: :utc_datetime)
    end

    create unique_index(:user_custom_attributes, [:user_id, :custom_attribute_id])
    create index(:user_custom_attributes, [:custom_attribute_id, :value])
  end
end
