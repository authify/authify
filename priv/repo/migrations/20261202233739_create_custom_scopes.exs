defmodule Authify.Repo.Migrations.CreateCustomScopes do
  use Ecto.Migration

  def change do
    create table(:custom_scopes) do
      add :organization_id, references(:organizations, on_delete: :delete_all), null: false
      add :name, :string, null: false
      add :description, :string

      timestamps(type: :utc_datetime)
    end

    # Uniqueness per organization and the primary definition lookup.
    create unique_index(:custom_scopes, [:organization_id, :name])
    create index(:custom_scopes, [:organization_id])
  end
end
