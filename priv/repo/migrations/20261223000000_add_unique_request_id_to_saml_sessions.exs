defmodule Authify.Repo.Migrations.AddUniqueRequestIdToSamlSessions do
  use Ecto.Migration

  def up do
    # Preserve pre-existing sessions while making the new unique index safe to
    # create: for duplicate (service_provider_id, request_id) rows, keep the
    # newest request_id and clear the older duplicates (NULL values are allowed
    # multiple times by the unique index).
    execute("""
    UPDATE saml_sessions AS older
    INNER JOIN saml_sessions AS newer
      ON newer.service_provider_id = older.service_provider_id
     AND newer.request_id = older.request_id
     AND newer.id > older.id
    SET older.request_id = NULL
    WHERE older.request_id IS NOT NULL
    """)

    create unique_index(
             :saml_sessions,
             [:service_provider_id, :request_id],
             name: :saml_sessions_service_provider_id_request_id_index
           )
  end

  def down do
    drop index(
           :saml_sessions,
           [:service_provider_id, :request_id],
           name: :saml_sessions_service_provider_id_request_id_index
         )
  end
end
