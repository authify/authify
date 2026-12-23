defmodule Authify.Repo.Migrations.AddUniqueRequestIdToSamlSessions do
  use Ecto.Migration

  def change do
    create unique_index(
             :saml_sessions,
             [:service_provider_id, :request_id],
             name: :saml_sessions_service_provider_id_request_id_index
           )
  end
end
