defmodule Authify.GlobalConfigurationSeedTest do
  use Authify.DataCase, async: true

  alias Authify.Accounts
  alias Authify.Configurations.Configuration
  alias Authify.Configurations.ConfigurationValue
  alias Authify.Configurations.Schemas.Global

  test "all global settings have committed rows seeded in the test database" do
    global_org = Accounts.get_global_organization()

    config =
      Repo.get_by!(Configuration,
        configurable_type: "Organization",
        configurable_id: global_org.id
      )

    seeded_names =
      ConfigurationValue
      |> where([v], v.configuration_id == ^config.id)
      |> select([v], v.setting_name)
      |> Repo.all()
      |> MapSet.new()

    expected_names =
      Global.settings()
      |> Enum.map(&Atom.to_string(&1.name))
      |> MapSet.new()

    missing = MapSet.difference(expected_names, seeded_names)

    assert MapSet.size(missing) == 0,
           "missing seeded global configuration rows: #{inspect(Enum.sort(missing))}"
  end
end
