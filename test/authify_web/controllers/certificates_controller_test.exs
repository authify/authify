defmodule AuthifyWeb.CertificatesControllerTest do
  @moduledoc false
  use AuthifyWeb.ConnCase, async: true

  import Authify.AccountsFixtures

  alias Authify.AuditLog
  alias Authify.Certificates

  setup %{conn: conn} do
    organization = organization_fixture()
    admin = user_fixture(organization: organization, role: "admin")

    conn =
      conn
      |> log_in_user(admin)

    %{conn: conn, organization: organization}
  end

  describe "POST /:org_slug/certificates" do
    test "manual upload logs audit event", %{conn: conn, organization: organization} do
      {certificate_pem, private_key_pem} = sample_pems(organization)

      params = %{
        "certificate" => %{
          "name" => "Manual Upload Cert",
          "usage" => "saml_signing",
          "certificate" => certificate_pem,
          "private_key" => private_key_pem,
          "is_active" => "false"
        }
      }

      conn = post(conn, "/#{organization.slug}/certificates", params)

      assert redirected_to(conn) =~ "/#{organization.slug}/certificates/"

      created_certificate =
        Certificates.list_certificates(organization)
        |> Enum.find(&(&1.name == "Manual Upload Cert"))

      assert created_certificate

      events =
        AuditLog.list_events(
          organization_id: organization.id,
          event_type: "certificate_created"
        )

      assert length(events) == 1
      event = hd(events)
      assert event.outcome == "success"
      assert event.metadata["source"] == "web"
      assert event.metadata["generated"] == false
      assert event.metadata["certificate_id"] == created_certificate.id
    end

    test "invalid upload logs failure", %{conn: conn, organization: organization} do
      conn =
        post(conn, "/#{organization.slug}/certificates", %{
          "certificate" => %{
            "name" => "",
            "usage" => "saml_signing"
          }
        })

      assert html_response(conn, 200)

      events =
        AuditLog.list_events(
          organization_id: organization.id,
          event_type: "certificate_created"
        )

      assert length(events) == 1
      event = hd(events)
      assert event.outcome == "failure"
      assert event.metadata["source"] == "web"
      assert Enum.any?(event.metadata["errors"], &String.contains?(&1, "name"))
    end
  end

  describe "PATCH /:org_slug/certificates/:id/activate" do
    test "activation is logged", %{conn: conn, organization: organization} do
      {certificate_pem, private_key_pem} = sample_pems(organization)

      {:ok, certificate} =
        Certificates.create_certificate(organization, %{
          "name" => "Inactive Cert",
          "usage" => "saml_signing",
          "certificate" => certificate_pem,
          "private_key" => private_key_pem,
          "is_active" => false
        })

      conn = patch(conn, "/#{organization.slug}/certificates/#{certificate.id}/activate")

      assert redirected_to(conn) == "/#{organization.slug}/certificates/#{certificate.id}"

      events =
        AuditLog.list_events(
          organization_id: organization.id,
          event_type: "certificate_activated"
        )

      assert length(events) == 1
      event = hd(events)
      assert event.outcome == "success"
      assert event.metadata["source"] == "web"
      assert event.metadata["certificate_id"] == certificate.id
      assert event.metadata["previous_state"]["is_active"] == false
    end
  end

  describe "PATCH /:org_slug/certificates/:id/deactivate" do
    test "deactivation is logged", %{conn: conn, organization: organization} do
      {certificate_pem, private_key_pem} = sample_pems(organization)

      {:ok, certificate} =
        Certificates.create_certificate(organization, %{
          "name" => "Active Cert",
          "usage" => "saml_signing",
          "certificate" => certificate_pem,
          "private_key" => private_key_pem,
          "is_active" => true
        })

      conn = patch(conn, "/#{organization.slug}/certificates/#{certificate.id}/deactivate")

      assert redirected_to(conn) == "/#{organization.slug}/certificates/#{certificate.id}"

      events =
        AuditLog.list_events(
          organization_id: organization.id,
          event_type: "certificate_deactivated"
        )

      assert length(events) == 1
      event = hd(events)
      assert event.outcome == "success"
      assert event.metadata["source"] == "web"
      assert event.metadata["certificate_id"] == certificate.id
      assert event.metadata["previous_state"]["is_active"] == true
    end
  end

  describe "DELETE /:org_slug/certificates/:id" do
    test "deletion is logged", %{conn: conn, organization: organization} do
      {certificate_pem, private_key_pem} = sample_pems(organization)

      {:ok, certificate} =
        Certificates.create_certificate(organization, %{
          "name" => "Disposable Cert",
          "usage" => "saml_signing",
          "certificate" => certificate_pem,
          "private_key" => private_key_pem,
          "is_active" => false
        })

      conn = delete(conn, "/#{organization.slug}/certificates/#{certificate.id}")

      assert redirected_to(conn) == "/#{organization.slug}/certificates"

      events =
        AuditLog.list_events(
          organization_id: organization.id,
          event_type: "certificate_deleted"
        )

      assert length(events) == 1
      event = hd(events)
      assert event.outcome == "success"
      assert event.metadata["source"] == "web"
      assert event.metadata["certificate_id"] == certificate.id
    end
  end

  defp sample_pems(organization) do
    {:ok, certificate} =
      Certificates.generate_certificate(organization, %{
        "name" => "Sample PEM",
        "usage" => "saml_signing",
        "is_active" => false
      })

    pem_tuple = {certificate.certificate, certificate.private_key}

    Certificates.delete_certificate(certificate)

    pem_tuple
  end

  describe "GET /:org_slug/certificates/:id/download/:type" do
    test "an organization admin can download the private key", %{
      conn: conn,
      organization: organization
    } do
      {certificate_pem, private_key_pem} = sample_pems(organization)

      {:ok, certificate} =
        Certificates.create_certificate(organization, %{
          "name" => "Downloadable Cert",
          "usage" => "saml_signing",
          "certificate" => certificate_pem,
          "private_key" => private_key_pem,
          "is_active" => true
        })

      conn =
        get(conn, "/#{organization.slug}/certificates/#{certificate.id}/download/private_key")

      assert conn.status == 200
      assert conn.resp_body == private_key_pem
    end

    test "download is denied and halted when the user may not access the certificate", %{
      organization: organization
    } do
      # A global administrator switched into a regular organization passes the
      # admin pipeline but is not a member of that organization, so the
      # certificate download guard must stop the request.
      {certificate_pem, private_key_pem} = sample_pems(organization)

      {:ok, certificate} =
        Certificates.create_certificate(organization, %{
          "name" => "Guarded Cert",
          "usage" => "saml_signing",
          "certificate" => certificate_pem,
          "private_key" => private_key_pem,
          "is_active" => true
        })

      global_org = Authify.Accounts.get_organization_by_slug("authify-global")
      global_admin = user_fixture(organization: global_org, role: "admin")

      conn =
        build_conn()
        |> Plug.Test.init_test_session(%{})
        |> Authify.Guardian.Plug.sign_in(global_admin)
        |> put_session(:current_organization_id, organization.id)
        |> get("/#{organization.slug}/certificates/#{certificate.id}/download/private_key")

      assert redirected_to(conn) == "/#{organization.slug}/certificates"
      assert Phoenix.Flash.get(conn.assigns.flash, :error) =~ "don't have permission"

      # No certificate material was served
      refute is_binary(conn.resp_body) and conn.resp_body =~ "PRIVATE KEY"
    end
  end
end
