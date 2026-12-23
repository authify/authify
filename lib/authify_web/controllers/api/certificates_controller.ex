defmodule AuthifyWeb.API.CertificatesController do
  use AuthifyWeb.API.BaseController

  alias Authify.Certificates
  alias AuthifyWeb.Helpers.AuditHelper

  @doc """
  GET /{org_slug}/api/certificates

  List certificates in the current organization with pagination.
  Requires certificates:read scope.
  """
  def index(conn, params) do
    case ensure_scope(conn, "certificates:read") do
      :ok ->
        organization = conn.assigns.current_organization

        {page, per_page} =
          AuthifyWeb.Controllers.Shared.ResourceHelpers.parse_api_pagination(params)

        # Get all certificates (filtering by usage will be added later)
        certificates = Certificates.list_certificates(organization)

        # Apply pagination manually for now
        offset = (page - 1) * per_page

        paginated_certificates =
          certificates
          |> Enum.drop(offset)
          |> Enum.take(per_page)

        total_count = length(certificates)

        render_collection_response(conn, paginated_certificates,
          resource_type: "certificate",
          exclude: [:private_key],
          page_info: %{
            page: page,
            per_page: per_page,
            total: total_count
          }
        )

      {:error, response} ->
        response
    end
  end

  @doc """
  GET /{org_slug}/api/certificates/:id

  Get a specific certificate by ID.
  Requires certificates:read scope.
  """
  def show(conn, %{"id" => id}) do
    case ensure_scope(conn, "certificates:read") do
      :ok ->
        organization = conn.assigns.current_organization

        try do
          certificate = Certificates.get_certificate!(id, organization)

          render_api_response(conn, certificate,
            resource_type: "certificate",
            exclude: [:private_key]
          )
        rescue
          Ecto.NoResultsError ->
            render_error_response(
              conn,
              :not_found,
              "resource_not_found",
              "Certificate not found in organization"
            )
        end

      {:error, response} ->
        response
    end
  end

  @doc """
  POST /{org_slug}/api/certificates

  Create a new certificate in the current organization.
  Requires certificates:write scope and an administrator actor: the
  changeset accepts caller-supplied private keys, certificate material,
  and organization placement, so creation is an administrative action.
  """
  def create(conn, %{"certificate" => certificate_params}) do
    with :ok <- ensure_scope(conn, "certificates:write"),
         :ok <-
           ensure_admin_actor(conn, "Only organization administrators may create certificates") do
      organization = conn.assigns.current_organization
      is_generated = certificate_params["generate_new"] == "true"

      create_certificate_for_org(conn, organization, certificate_params, is_generated)
    else
      {:error, response} -> response
    end
  end

  def create(conn, _params) do
    with :ok <- ensure_scope(conn, "certificates:write"),
         :ok <-
           ensure_admin_actor(conn, "Only organization administrators may create certificates") do
      render_error_response(
        conn,
        :bad_request,
        "invalid_request",
        "Request must include certificate parameters"
      )
    else
      {:error, response} -> response
    end
  end

  defp create_certificate_for_org(conn, organization, certificate_params, true) do
    case Certificates.generate_saml_signing_certificate(organization, certificate_params) do
      {:ok, certificate} ->
        handle_certificate_creation_success(conn, certificate, true)

      {:error, %Ecto.Changeset{} = changeset} ->
        handle_certificate_creation_failure(conn, changeset, certificate_params, true)
    end
  end

  defp create_certificate_for_org(conn, organization, certificate_params, false) do
    case Certificates.create_certificate(organization, certificate_params) do
      {:ok, certificate} ->
        handle_certificate_creation_success(conn, certificate, false)

      {:error, %Ecto.Changeset{} = changeset} ->
        handle_certificate_creation_failure(conn, changeset, certificate_params, false)
    end
  end

  defp handle_certificate_creation_success(conn, certificate, generated) do
    AuditHelper.log_certificate_event(conn, :certificate_created, certificate,
      generated: generated,
      extra_metadata: %{source: "api"}
    )

    render_api_response(conn, certificate,
      resource_type: "certificate",
      exclude: [:private_key],
      status: :created
    )
  end

  defp handle_certificate_creation_failure(conn, changeset, certificate_params, generated) do
    AuditHelper.log_certificate_failure(
      conn,
      :certificate_created,
      AuditHelper.changeset_errors(changeset),
      extra_metadata: %{
        source: "api",
        attempted_name: certificate_params["name"],
        usage: certificate_params["usage"],
        generated: generated
      }
    )

    render_validation_errors(conn, changeset)
  end

  @doc """
  PUT /{org_slug}/api/certificates/:id

  Update a certificate.
  Requires certificates:write scope and an administrator actor: the
  changeset accepts caller-supplied private keys, certificate material,
  and organization placement.
  """
  def update(conn, %{"id" => id, "certificate" => certificate_params}) do
    with :ok <- ensure_scope(conn, "certificates:write"),
         :ok <-
           ensure_admin_actor(conn, "Only organization administrators may update certificates") do
      organization = conn.assigns.current_organization

      try do
        certificate = Certificates.get_certificate!(id, organization)

        case Certificates.update_certificate(certificate, certificate_params) do
          {:ok, updated_certificate} ->
            maybe_log_activation_change(
              conn,
              certificate,
              updated_certificate,
              certificate_params,
              source: "api"
            )

            render_api_response(conn, updated_certificate,
              resource_type: "certificate",
              exclude: [:private_key]
            )

          {:error, %Ecto.Changeset{} = changeset} ->
            maybe_log_activation_failure(conn, certificate, certificate_params, changeset,
              source: "api"
            )

            render_validation_errors(conn, changeset)
        end
      rescue
        Ecto.NoResultsError ->
          render_error_response(
            conn,
            :not_found,
            "resource_not_found",
            "Certificate not found in organization"
          )
      end
    else
      {:error, response} -> response
    end
  end

  def update(conn, %{"id" => _id}) do
    with :ok <- ensure_scope(conn, "certificates:write"),
         :ok <-
           ensure_admin_actor(conn, "Only organization administrators may update certificates") do
      render_error_response(
        conn,
        :bad_request,
        "invalid_request",
        "Request must include certificate parameters"
      )
    else
      {:error, response} -> response
    end
  end

  @doc """
  DELETE /{org_slug}/api/certificates/:id

  Delete a certificate from the organization.
  Requires certificates:write scope and an administrator actor.
  """
  def delete(conn, %{"id" => id}) do
    with :ok <- ensure_scope(conn, "certificates:write"),
         :ok <-
           ensure_admin_actor(conn, "Only organization administrators may delete certificates") do
      organization = conn.assigns.current_organization

      try do
        certificate = Certificates.get_certificate!(id, organization)

        case Certificates.delete_certificate(certificate) do
          {:ok, _deleted_certificate} ->
            AuditHelper.log_certificate_event(conn, :certificate_deleted, certificate,
              extra_metadata: %{source: "api"}
            )

            conn |> put_status(:no_content) |> json(%{})

          {:error, %Ecto.Changeset{} = changeset} ->
            AuditHelper.log_certificate_failure(
              conn,
              :certificate_deleted,
              AuditHelper.changeset_errors(changeset),
              certificate: certificate,
              extra_metadata: %{source: "api"}
            )

            render_validation_errors(conn, changeset)
        end
      rescue
        Ecto.NoResultsError ->
          render_error_response(
            conn,
            :not_found,
            "resource_not_found",
            "Certificate not found in organization"
          )
      end
    else
      {:error, response} -> response
    end
  end

  @doc """
  PATCH /{org_slug}/api/certificates/:id/activate

  Activate a certificate.
  Requires certificates:write scope and an administrator actor.
  """
  def activate(conn, %{"id" => id}) do
    with :ok <- ensure_scope(conn, "certificates:write"),
         :ok <-
           ensure_admin_actor(conn, "Only organization administrators may activate certificates") do
      organization = conn.assigns.current_organization

      try do
        certificate = Certificates.get_certificate!(id, organization)

        case Certificates.update_certificate(certificate, %{"is_active" => true}) do
          {:ok, updated_certificate} ->
            AuditHelper.log_certificate_event(conn, :certificate_activated, updated_certificate,
              previous_state: %{"is_active" => certificate.is_active},
              extra_metadata: %{source: "api"}
            )

            render_api_response(conn, updated_certificate,
              resource_type: "certificate",
              exclude: [:private_key]
            )

          {:error, %Ecto.Changeset{} = changeset} ->
            AuditHelper.log_certificate_failure(
              conn,
              :certificate_activated,
              AuditHelper.changeset_errors(changeset),
              certificate: certificate,
              extra_metadata: %{source: "api"}
            )

            render_validation_errors(conn, changeset)
        end
      rescue
        Ecto.NoResultsError ->
          render_error_response(
            conn,
            :not_found,
            "resource_not_found",
            "Certificate not found in organization"
          )
      end
    else
      {:error, response} -> response
    end
  end

  @doc """
  PATCH /{org_slug}/api/certificates/:id/deactivate

  Deactivate a certificate.
  Requires certificates:write scope and an administrator actor.
  """
  def deactivate(conn, %{"id" => id}) do
    with :ok <- ensure_scope(conn, "certificates:write"),
         :ok <-
           ensure_admin_actor(
             conn,
             "Only organization administrators may deactivate certificates"
           ) do
      organization = conn.assigns.current_organization

      try do
        certificate = Certificates.get_certificate!(id, organization)

        case Certificates.update_certificate(certificate, %{"is_active" => false}) do
          {:ok, updated_certificate} ->
            AuditHelper.log_certificate_event(
              conn,
              :certificate_deactivated,
              updated_certificate,
              previous_state: %{"is_active" => certificate.is_active},
              extra_metadata: %{source: "api"}
            )

            render_api_response(conn, updated_certificate,
              resource_type: "certificate",
              exclude: [:private_key]
            )

          {:error, %Ecto.Changeset{} = changeset} ->
            AuditHelper.log_certificate_failure(
              conn,
              :certificate_deactivated,
              AuditHelper.changeset_errors(changeset),
              certificate: certificate,
              extra_metadata: %{source: "api"}
            )

            render_validation_errors(conn, changeset)
        end
      rescue
        Ecto.NoResultsError ->
          render_error_response(
            conn,
            :not_found,
            "resource_not_found",
            "Certificate not found in organization"
          )
      end
    else
      {:error, response} -> response
    end
  end

  @doc """
  GET /{org_slug}/api/certificates/:id/download/:type

  Download certificate or private key.
  Requires certificates:read scope; the private key additionally requires
  an administrator actor (mirroring the web application's admin-only rules).
  """
  def download(conn, %{"id" => id, "type" => type}) when type in ["certificate", "private_key"] do
    with :ok <- ensure_scope(conn, "certificates:read"),
         :ok <- ensure_key_access(conn, type) do
      organization = conn.assigns.current_organization

      # Public certificate PEM must remain accessible even for soft-deleted certs
      # (needed for offline verification of signed audit log events)
      include_deleted = type == "certificate"

      try do
        certificate =
          Certificates.get_certificate!(id, organization, include_deleted: include_deleted)

        {content, filename} =
          case type do
            "certificate" ->
              {certificate.certificate, "#{sanitize_filename(certificate.name)}_certificate.pem"}

            "private_key" ->
              {certificate.private_key, "#{sanitize_filename(certificate.name)}_private_key.pem"}
          end

        conn
        |> put_resp_content_type("application/x-pem-file")
        |> put_resp_header("content-disposition", "attachment; filename=\"#{filename}\"")
        |> send_resp(200, content)
      rescue
        Ecto.NoResultsError ->
          render_error_response(
            conn,
            :not_found,
            "resource_not_found",
            "Certificate not found in organization"
          )
      end
    else
      {:error, response} -> response
    end
  end

  def download(conn, %{"id" => _id, "type" => type}) do
    render_error_response(
      conn,
      :bad_request,
      "invalid_request",
      "Invalid download type: #{type}. Must be 'certificate' or 'private_key'"
    )
  end

  # The signing private key is sensitive: only administrator actors may
  # download it. The public certificate PEM remains readable by any caller
  # holding the certificates:read scope (offline verification).
  defp ensure_key_access(conn, "private_key") do
    ensure_admin_actor(conn, "Only organization administrators may download private keys")
  end

  defp ensure_key_access(_conn, "certificate"), do: :ok

  defp maybe_log_activation_change(conn, original, updated, params, opts) do
    if updated.is_active != original.is_active do
      event_type =
        if updated.is_active, do: :certificate_activated, else: :certificate_deactivated

      attempted_state =
        case Map.fetch(params, "is_active") do
          {:ok, value} -> truthy?(value)
          :error -> updated.is_active
        end

      AuditHelper.log_certificate_event(conn, event_type, updated,
        previous_state: %{"is_active" => original.is_active},
        extra_metadata: %{source: opts[:source], attempted_state: attempted_state}
      )
    end
  end

  defp maybe_log_activation_failure(conn, certificate, params, changeset, opts) do
    case params do
      %{"is_active" => desired} ->
        event_type =
          if truthy?(desired), do: :certificate_activated, else: :certificate_deactivated

        AuditHelper.log_certificate_failure(
          conn,
          event_type,
          AuditHelper.changeset_errors(changeset),
          certificate: certificate,
          extra_metadata: %{source: opts[:source], attempted_state: truthy?(desired)}
        )

      _ ->
        :ok
    end
  end

  defp truthy?(value) when value in [true, "true", 1, "1", "on"], do: true
  defp truthy?(_value), do: false

  # Sanitize filename to prevent header injection
  defp sanitize_filename(name) do
    name
    |> String.replace(~r/[^\w\-\.]/, "_")
    |> String.slice(0, 200)
  end
end
