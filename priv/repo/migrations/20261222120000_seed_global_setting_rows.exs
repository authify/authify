defmodule Authify.Repo.Migrations.SeedGlobalSettingRows do
  use Ecto.Migration
  import Ecto.Query

  # Pre-create empty rows for optional global settings in the test environment.
  # Tests run in concurrent MySQL sandbox transactions; when a setting row does
  # not exist yet, two async modules that set the same global setting both try
  # to INSERT its unique (configuration_id, setting_name) key and InnoDB
  # deadlocks. With the rows present, those writes are updates to the same
  # existing row, which serialize without deadlocking.
  #
  # In production this migration is a no-op: the settings remain absent until
  # configured, and reads still fall back to the schema defaults.
  @setting_names ["support_email", "email_link_domain"]

  def up do
    unless Application.get_env(:authify, :env) == :test do
      :ok
    else
      seed_rows()
    end
  end

  defp seed_rows do
    global_org_id =
      repo().one(
        from(o in "organizations",
          where: o.slug == "authify-global",
          select: o.id
        )
      )

    if global_org_id do
      config_id =
        repo().one(
          from(c in "configurations",
            where:
              c.configurable_type == "Organization" and
                c.configurable_id == ^global_org_id,
            select: c.id
          )
        )

      if config_id do
        now = DateTime.truncate(DateTime.utc_now(), :second)

        Enum.each(@setting_names, fn setting_name ->
          existing =
            repo().one(
              from(cv in "configuration_values",
                where:
                  cv.configuration_id == ^config_id and
                    cv.setting_name == ^setting_name,
                select: cv.id
              )
            )

          unless existing do
            repo().insert_all("configuration_values", [
              %{
                configuration_id: config_id,
                setting_name: setting_name,
                value: nil,
                inserted_at: now,
                updated_at: now
              }
            ])
          end
        end)
      end
    end
  end

  def down do
    :ok
  end
end
