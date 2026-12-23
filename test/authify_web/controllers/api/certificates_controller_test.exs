defmodule AuthifyWeb.API.CertificatesControllerTest do
  use AuthifyWeb.ConnCase, async: true

  import Authify.AccountsFixtures
  alias Authify.AuditLog
  alias Authify.Certificates

  setup %{conn: conn} do
    organization = organization_fixture()
    admin_user = user_fixture(organization: organization, role: "admin")

    # Generate test certificates directly using the existing functionality
    {:ok, certificate1} =
      Authify.Certificates.generate_saml_signing_certificate(organization, %{
        "name" => "SAML Signing Cert",
        "usage" => "saml_signing"
      })

    {:ok, certificate2} =
      Authify.Certificates.generate_saml_signing_certificate(organization, %{
        "name" => "OAuth Signing Cert",
        "usage" => "oauth_signing"
      })

    # Deactivate the second certificate for testing
    {:ok, certificate2} =
      Authify.Certificates.update_certificate(certificate2, %{"is_active" => false})

    # Set up API headers and authentication as admin
    conn =
      conn
      |> put_req_header("accept", "application/vnd.authify.v1+json")
      |> put_req_header("content-type", "application/vnd.authify.v1+json")
      |> log_in_user(admin_user)
      |> assign(:current_user, admin_user)
      |> assign(:current_organization, organization)
      |> assign(:api_authenticated, true)
      |> assign(:current_scopes, ["certificates:read", "certificates:write"])

    %{
      conn: conn,
      admin_user: admin_user,
      organization: organization,
      certificate1: certificate1,
      certificate2: certificate2
    }
  end

  describe "GET /api/certificates" do
    test "returns paginated list of certificates with HATEOAS", %{
      conn: conn,
      organization: organization
    } do
      conn = get(conn, "/#{organization.slug}/api/certificates")

      assert %{
               "data" => certificates,
               "links" => %{
                 "self" => _self_link,
                 "first" => _first_link
               },
               "meta" => %{
                 "total" => 2,
                 "page" => 1,
                 "per_page" => 25
               }
             } = json_response(conn, 200)

      assert length(certificates) == 2

      # Check certificate structure
      cert_data = List.first(certificates)

      assert %{
               "id" => _,
               "type" => "certificate",
               "attributes" => attributes,
               "links" => %{"self" => _self_link}
             } = cert_data

      # Verify private key is excluded
      refute Map.has_key?(attributes, "private_key")

      # Verify expected attributes are present
      assert Map.has_key?(attributes, "name")
      assert Map.has_key?(attributes, "usage")
      assert Map.has_key?(attributes, "is_active")
      assert Map.has_key?(attributes, "expires_at")
    end

    test "supports pagination parameters", %{conn: conn, organization: organization} do
      conn = get(conn, "/#{organization.slug}/api/certificates?page=1&per_page=1")

      assert %{
               "data" => certificates,
               "meta" => %{
                 "total" => 2,
                 "page" => 1,
                 "per_page" => 1
               }
             } = json_response(conn, 200)

      assert length(certificates) == 1
    end

    test "requires appropriate Management API scopes", %{conn: conn, organization: organization} do
      # Set up connection as regular user
      conn =
        conn
        # Regular user without certificate scopes
        |> assign(:current_scopes, ["profile:read"])

      conn = get(conn, "/#{organization.slug}/api/certificates")

      assert %{
               "error" => %{
                 "type" => "insufficient_scope",
                 "message" => "Insufficient scope to access this resource"
               }
             } = json_response(conn, 403)
    end
  end

  describe "GET /api/certificates/:id" do
    test "returns certificate details", %{
      conn: conn,
      certificate1: certificate,
      organization: organization
    } do
      conn = get(conn, "/#{organization.slug}/api/certificates/#{certificate.id}")

      assert %{
               "data" => %{
                 "id" => id,
                 "type" => "certificate",
                 "attributes" => attributes,
                 "links" => %{"self" => _self_link}
               }
             } = json_response(conn, 200)

      assert id == to_string(certificate.id)
      assert attributes["name"] == certificate.name
      assert attributes["usage"] == certificate.usage
      refute Map.has_key?(attributes, "private_key")
    end

    test "returns 404 for non-existent certificate", %{conn: conn, organization: organization} do
      conn = get(conn, "/#{organization.slug}/api/certificates/99999")

      assert %{
               "error" => %{
                 "type" => "resource_not_found",
                 "message" => "Certificate not found in organization"
               }
             } = json_response(conn, 404)
    end
  end

  describe "POST /api/certificates" do
    test "creates certificate with valid manual data", %{conn: conn, organization: organization} do
      # Generate a fresh certificate for manual upload test
      {:ok, temp_cert} =
        Authify.Certificates.generate_saml_signing_certificate(organization, %{
          "name" => "Temp Cert for Manual Test",
          "usage" => "saml_signing"
        })

      cert_attrs = %{
        "certificate" => %{
          "name" => "Test Manual Cert",
          "usage" => "saml_signing",
          "certificate" => temp_cert.certificate,
          "private_key" => temp_cert.private_key,
          "is_active" => false
        }
      }

      conn = post(conn, "/#{organization.slug}/api/certificates", cert_attrs)

      assert %{
               "data" => %{
                 "type" => "certificate",
                 "attributes" => attributes
               }
             } = json_response(conn, 201)

      assert attributes["name"] == "Test Manual Cert"
      assert attributes["usage"] == "saml_signing"
      assert attributes["is_active"] == false
      refute Map.has_key?(attributes, "private_key")

      events =
        AuditLog.list_events(
          organization_id: organization.id,
          event_type: "certificate_created"
        )

      assert length(events) == 1
      event = hd(events)
      assert event.outcome == "success"
      assert event.metadata["generated"] == false
      assert event.metadata["source"] == "api"
      assert event.metadata["certificate_name"] == "Test Manual Cert"

      # Clean up the temp certificate
      Authify.Certificates.delete_certificate(temp_cert)
    end

    test "generates new certificate when requested", %{conn: conn, organization: organization} do
      cert_attrs = %{
        "certificate" => %{
          "name" => "Generated SAML Cert",
          "usage" => "saml_signing",
          "generate_new" => "true"
        }
      }

      conn = post(conn, "/#{organization.slug}/api/certificates", cert_attrs)

      assert %{
               "data" => %{
                 "type" => "certificate",
                 "attributes" => attributes
               }
             } = json_response(conn, 201)

      assert attributes["name"] == "Generated SAML Cert"
      assert attributes["usage"] == "saml_signing"
      refute Map.has_key?(attributes, "private_key")

      events =
        AuditLog.list_events(
          organization_id: organization.id,
          event_type: "certificate_created"
        )

      assert length(events) == 1
      event = hd(events)
      assert event.outcome == "success"
      assert event.metadata["generated"] == true
      assert event.metadata["source"] == "api"
      assert event.metadata["certificate_name"] == "Generated SAML Cert"
    end

    test "returns validation errors for invalid data", %{conn: conn, organization: organization} do
      invalid_attrs = %{
        "certificate" => %{
          "name" => "",
          "usage" => "invalid_usage"
        }
      }

      conn = post(conn, "/#{organization.slug}/api/certificates", invalid_attrs)

      assert %{
               "error" => %{
                 "type" => "validation_failed",
                 "details" => details
               }
             } = json_response(conn, 422)

      assert details["name"]
      assert details["usage"]

      events =
        AuditLog.list_events(
          organization_id: organization.id,
          event_type: "certificate_created"
        )

      assert length(events) == 1
      event = hd(events)
      assert event.outcome == "failure"
      assert Enum.any?(event.metadata["errors"], &String.contains?(&1, "usage"))
      assert event.metadata["source"] == "api"
    end

    test "requires appropriate Management API scopes", %{conn: conn, organization: organization} do
      # Set up connection as regular user
      conn =
        conn
        # Regular user without certificate scopes
        |> assign(:current_scopes, ["profile:read"])

      cert_attrs = %{
        "certificate" => %{
          "name" => "Test Cert",
          "usage" => "saml_signing",
          "generate_new" => "true"
        }
      }

      conn = post(conn, "/#{organization.slug}/api/certificates", cert_attrs)

      assert %{
               "error" => %{
                 "type" => "insufficient_scope",
                 "message" => "Insufficient scope to access this resource"
               }
             } = json_response(conn, 403)
    end

    test "returns error for missing certificate parameters", %{
      conn: conn,
      organization: organization
    } do
      conn = post(conn, "/#{organization.slug}/api/certificates", %{})

      assert %{
               "error" => %{
                 "type" => "invalid_request",
                 "message" => "Request must include certificate parameters"
               }
             } = json_response(conn, 400)
    end

    test "rejects a non-administrator with the certificates:write scope", %{
      conn: conn,
      organization: organization
    } do
      # Certificate creation accepts caller-supplied private keys and
      # organization placement, so it requires an administrator actor.
      regular_user = user_fixture(organization: organization, role: "user")

      conn =
        conn
        |> assign(:current_user, regular_user)

      cert_attrs = %{
        "certificate" => %{
          "name" => "Test Cert",
          "usage" => "saml_signing",
          "generate_new" => "true"
        }
      }

      response =
        conn
        |> post("/#{organization.slug}/api/certificates", cert_attrs)
        |> json_response(403)

      assert response["error"]["type"] == "insufficient_permissions"
    end
  end

  describe "PUT /api/certificates/:id" do
    test "updates certificate with valid data", %{
      conn: conn,
      certificate1: certificate,
      organization: organization
    } do
      update_attrs = %{
        "certificate" => %{
          "name" => "Updated Certificate Name"
        }
      }

      conn = put(conn, "/#{organization.slug}/api/certificates/#{certificate.id}", update_attrs)

      assert %{
               "data" => %{
                 "attributes" => attributes
               }
             } = json_response(conn, 200)

      assert attributes["name"] == "Updated Certificate Name"
    end

    test "returns validation errors for invalid data", %{
      conn: conn,
      certificate1: certificate,
      organization: organization
    } do
      invalid_attrs = %{
        "certificate" => %{
          "usage" => "invalid_usage"
        }
      }

      conn = put(conn, "/#{organization.slug}/api/certificates/#{certificate.id}", invalid_attrs)

      assert %{
               "error" => %{
                 "type" => "validation_failed",
                 "details" => details
               }
             } = json_response(conn, 422)

      assert details["usage"]
    end

    test "returns 404 for non-existent certificate", %{conn: conn, organization: organization} do
      conn =
        put(conn, "/#{organization.slug}/api/certificates/99999", %{
          "certificate" => %{"name" => "Updated"}
        })

      assert %{
               "error" => %{
                 "type" => "resource_not_found"
               }
             } = json_response(conn, 404)
    end

    test "rejects a non-administrator updating a certificate", %{
      conn: conn,
      certificate1: certificate,
      organization: organization
    } do
      # Certificate updates accept caller-supplied private keys, certificate
      # material, and organization placement, so they require an administrator
      # actor.
      regular_user = user_fixture(organization: organization, role: "user")

      conn =
        conn
        |> assign(:current_user, regular_user)

      response =
        conn
        |> put(
          "/#{organization.slug}/api/certificates/#{certificate.id}",
          %{"certificate" => %{"name" => "Updated"}}
        )
        |> json_response(403)

      assert response["error"]["type"] == "insufficient_permissions"

      # The certificate was not changed
      assert Certificates.get_certificate!(certificate.id, organization).name ==
               "SAML Signing Cert"
    end

    test "does not allow moving a certificate across organizations", %{
      conn: conn,
      certificate1: certificate,
      organization: organization
    } do
      # Organization placement is immutable: an update cannot move a
      # certificate to another organization (which would also let a caller
      # deactivate another organization's certificate).
      other_org = organization_fixture()

      conn =
        put(conn, "/#{organization.slug}/api/certificates/#{certificate.id}", %{
          "certificate" => %{"name" => "Renamed", "organization_id" => other_org.id}
        })

      assert json_response(conn, 200)

      updated = Authify.Repo.get!(Authify.Accounts.Certificate, certificate.id)
      assert updated.name == "Renamed"
      assert updated.organization_id == organization.id
    end
  end

  describe "DELETE /api/certificates/:id" do
    test "deletes certificate", %{
      conn: conn,
      certificate2: certificate,
      organization: organization
    } do
      conn = delete(conn, "/#{organization.slug}/api/certificates/#{certificate.id}")

      assert response(conn, 204)

      events =
        AuditLog.list_events(
          organization_id: organization.id,
          event_type: "certificate_deleted"
        )

      assert length(events) == 1
      event = hd(events)
      assert event.outcome == "success"
      assert event.metadata["source"] == "api"
      assert event.metadata["certificate_id"] == certificate.id
    end

    test "returns 404 for non-existent certificate", %{conn: conn, organization: organization} do
      conn = delete(conn, "/#{organization.slug}/api/certificates/99999")

      assert %{
               "error" => %{
                 "type" => "resource_not_found"
               }
             } = json_response(conn, 404)
    end

    test "rejects a non-administrator deleting a certificate", %{
      conn: conn,
      certificate2: certificate,
      organization: organization
    } do
      # Certificate deletion is an administrative action.
      regular_user = user_fixture(organization: organization, role: "user")

      conn =
        conn
        |> assign(:current_user, regular_user)

      response =
        conn
        |> delete("/#{organization.slug}/api/certificates/#{certificate.id}")
        |> json_response(403)

      assert response["error"]["type"] == "insufficient_permissions"

      # The certificate still exists
      assert Certificates.get_certificate!(certificate.id, organization)
    end
  end

  describe "PATCH /api/certificates/:id/activate" do
    test "activates certificate", %{
      conn: conn,
      certificate2: certificate,
      organization: organization
    } do
      conn = patch(conn, "/#{organization.slug}/api/certificates/#{certificate.id}/activate")

      assert %{
               "data" => %{
                 "attributes" => attributes
               }
             } = json_response(conn, 200)

      assert attributes["is_active"] == true

      events =
        AuditLog.list_events(
          organization_id: organization.id,
          event_type: "certificate_activated"
        )

      assert length(events) == 1
      event = hd(events)
      assert event.outcome == "success"
      assert event.metadata["source"] == "api"
      assert event.metadata["certificate_id"] == certificate.id
      assert event.metadata["previous_state"]["is_active"] == false
    end

    test "returns 404 for non-existent certificate", %{conn: conn, organization: organization} do
      conn = patch(conn, "/#{organization.slug}/api/certificates/99999/activate")

      assert %{
               "error" => %{
                 "type" => "resource_not_found"
               }
             } = json_response(conn, 404)
    end

    test "rejects a non-administrator activating a certificate", %{
      conn: conn,
      certificate2: certificate,
      organization: organization
    } do
      # Activating a certificate is an administrative action.
      regular_user = user_fixture(organization: organization, role: "user")

      conn =
        conn
        |> assign(:current_user, regular_user)

      response =
        conn
        |> patch("/#{organization.slug}/api/certificates/#{certificate.id}/activate")
        |> json_response(403)

      assert response["error"]["type"] == "insufficient_permissions"

      # The certificate state was not changed
      assert Certificates.get_certificate!(certificate.id, organization).is_active == false
    end
  end

  describe "PATCH /api/certificates/:id/deactivate" do
    test "deactivates certificate", %{
      conn: conn,
      certificate1: certificate,
      organization: organization
    } do
      {:ok, certificate} =
        Authify.Certificates.update_certificate(certificate, %{"is_active" => true})

      conn = patch(conn, "/#{organization.slug}/api/certificates/#{certificate.id}/deactivate")

      assert %{
               "data" => %{
                 "attributes" => attributes
               }
             } = json_response(conn, 200)

      assert attributes["is_active"] == false

      events =
        AuditLog.list_events(
          organization_id: organization.id,
          event_type: "certificate_deactivated"
        )

      assert length(events) == 1
      event = hd(events)
      assert event.outcome == "success"
      assert event.metadata["source"] == "api"
      assert event.metadata["certificate_id"] == certificate.id
      assert event.metadata["previous_state"]["is_active"] == true
    end

    test "returns 404 for non-existent certificate", %{conn: conn, organization: organization} do
      conn = patch(conn, "/#{organization.slug}/api/certificates/99999/deactivate")

      assert %{
               "error" => %{
                 "type" => "resource_not_found"
               }
             } = json_response(conn, 404)
    end

    test "rejects a non-administrator deactivating a certificate", %{
      conn: conn,
      certificate1: certificate,
      organization: organization
    } do
      # Deactivating a certificate is an administrative action. Start from
      # the active state so the rejected attempt would have been meaningful.
      {:ok, certificate} =
        Certificates.update_certificate(certificate, %{"is_active" => true})

      regular_user = user_fixture(organization: organization, role: "user")

      conn =
        conn
        |> assign(:current_user, regular_user)

      response =
        conn
        |> patch("/#{organization.slug}/api/certificates/#{certificate.id}/deactivate")
        |> json_response(403)

      assert response["error"]["type"] == "insufficient_permissions"

      # The certificate state was not changed (still active)
      assert Certificates.get_certificate!(certificate.id, organization).is_active == true
    end
  end

  describe "DELETE /certificates/:id (soft-delete)" do
    test "marks certificate as deleted but does not remove it", %{conn: conn, organization: org} do
      {:ok, cert} = Certificates.generate_certificate(org, %{"usage" => "saml_signing"})

      conn = delete(conn, ~p"/#{org.slug}/api/certificates/#{cert.id}")
      assert response(conn, 204)

      # Row still in DB with deleted_at set
      raw = Authify.Repo.get(Authify.Accounts.Certificate, cert.id)
      assert raw.deleted_at != nil
    end

    test "returns 404 when certificate already soft-deleted", %{conn: conn, organization: org} do
      {:ok, cert} = Certificates.generate_certificate(org, %{"usage" => "saml_signing"})
      {:ok, _} = Certificates.delete_certificate(cert)

      conn = delete(conn, ~p"/#{org.slug}/api/certificates/#{cert.id}")
      assert json_response(conn, 404)["error"]["type"] == "resource_not_found"
    end
  end

  describe "GET /certificates/:id/download/certificate for soft-deleted" do
    test "returns PEM for a soft-deleted certificate", %{conn: conn, organization: org} do
      {:ok, cert} = Certificates.generate_certificate(org, %{"usage" => "saml_signing"})
      {:ok, _} = Certificates.delete_certificate(cert)

      conn = get(conn, ~p"/#{org.slug}/api/certificates/#{cert.id}/download/certificate")
      assert response(conn, 200) =~ "BEGIN CERTIFICATE"
    end

    test "returns 404 for private_key download of soft-deleted certificate", %{
      conn: conn,
      organization: org
    } do
      {:ok, cert} = Certificates.generate_certificate(org, %{"usage" => "saml_signing"})
      {:ok, _} = Certificates.delete_certificate(cert)

      conn = get(conn, ~p"/#{org.slug}/api/certificates/#{cert.id}/download/private_key")
      assert json_response(conn, 404)["error"]["type"] == "resource_not_found"
    end
  end

  describe "GET /api/certificates/:id/download/:type" do
    test "downloads certificate file", %{
      conn: conn,
      certificate1: certificate,
      organization: organization
    } do
      conn =
        get(conn, "/#{organization.slug}/api/certificates/#{certificate.id}/download/certificate")

      assert response(conn, 200)
      [content_type] = get_resp_header(conn, "content-type")
      assert String.starts_with?(content_type, "application/x-pem-file")

      assert get_resp_header(conn, "content-disposition") == [
               "attachment; filename=\"SAML_Signing_Cert_certificate.pem\""
             ]
    end

    test "downloads private key file", %{
      conn: conn,
      certificate1: certificate,
      organization: organization
    } do
      conn =
        get(conn, "/#{organization.slug}/api/certificates/#{certificate.id}/download/private_key")

      assert response(conn, 200)
      [content_type] = get_resp_header(conn, "content-type")
      assert String.starts_with?(content_type, "application/x-pem-file")

      assert get_resp_header(conn, "content-disposition") == [
               "attachment; filename=\"SAML_Signing_Cert_private_key.pem\""
             ]
    end

    test "rejects a non-administrator downloading the private key", %{
      conn: conn,
      certificate1: certificate,
      organization: organization
    } do
      # The signing private key is sensitive: downloading it requires an
      # administrator actor, mirroring the web application's admin-only
      # certificate management rules.
      regular_user = user_fixture(organization: organization, role: "user")

      conn =
        conn
        |> assign(:current_user, regular_user)

      response =
        conn
        |> get("/#{organization.slug}/api/certificates/#{certificate.id}/download/private_key")
        |> json_response(403)

      assert response["error"]["type"] == "insufficient_permissions"
    end

    test "allows a non-administrator to download the public certificate", %{
      conn: conn,
      certificate1: certificate,
      organization: organization
    } do
      # The public certificate PEM stays readable by any caller holding the
      # scope (offline verification of signed events); only the private key
      # is restricted to administrators.
      regular_user = user_fixture(organization: organization, role: "user")

      conn =
        conn
        |> assign(:current_user, regular_user)
        |> get("/#{organization.slug}/api/certificates/#{certificate.id}/download/certificate")

      assert response(conn, 200)
    end

    test "returns error for invalid download type", %{
      conn: conn,
      certificate1: certificate,
      organization: organization
    } do
      conn =
        get(
          conn,
          "/#{organization.slug}/api/certificates/#{certificate.id}/download/invalid_type"
        )

      assert %{
               "error" => %{
                 "type" => "invalid_request",
                 "message" =>
                   "Invalid download type: invalid_type. Must be 'certificate' or 'private_key'"
               }
             } = json_response(conn, 400)
    end

    test "returns 404 for non-existent certificate", %{conn: conn, organization: organization} do
      conn = get(conn, "/#{organization.slug}/api/certificates/99999/download/certificate")

      assert %{
               "error" => %{
                 "type" => "resource_not_found"
               }
             } = json_response(conn, 404)
    end
  end
end
