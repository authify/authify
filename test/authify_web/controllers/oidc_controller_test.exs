defmodule AuthifyWeb.OIDCControllerTest do
  use AuthifyWeb.ConnCase, async: true

  import Authify.AccountsFixtures

  alias Authify.Certificates

  describe "discovery" do
    test "returns organization-scoped OIDC configuration", %{conn: conn} do
      organization = organization_fixture()
      conn = get(conn, ~p"/#{organization.slug}/.well-known/openid-configuration")
      response = json_response(conn, 200)

      base_url = AuthifyWeb.Endpoint.url()
      org_base_url = "#{base_url}/#{organization.slug}"

      # Verify organization-specific URLs
      assert response["issuer"] == org_base_url
      assert response["authorization_endpoint"] == "#{org_base_url}/oauth/authorize"
      assert response["token_endpoint"] == "#{org_base_url}/oauth/token"
      assert response["userinfo_endpoint"] == "#{org_base_url}/oauth/userinfo"
      assert response["jwks_uri"] == "#{org_base_url}/.well-known/jwks"

      # Verify supported features
      assert "code" in response["response_types_supported"]
      assert "RS256" in response["id_token_signing_alg_values_supported"]
      assert "openid" in response["scopes_supported"]
      assert "profile" in response["scopes_supported"]
      assert "email" in response["scopes_supported"]
      assert "phone" in response["scopes_supported"]

      # Extended profile claims
      assert "picture" in response["claims_supported"]
      assert "locale" in response["claims_supported"]
      assert "zoneinfo" in response["claims_supported"]
      assert "website" in response["claims_supported"]
      assert "phone_number" in response["claims_supported"]
      assert "phone_number_verified" in response["claims_supported"]
      assert "team" in response["claims_supported"]
      assert "title" in response["claims_supported"]
    end

    test "advertises org-defined custom scopes in scopes_supported", %{conn: conn} do
      organization = organization_fixture()

      assert {:ok, _} =
               Authify.Accounts.create_custom_scope(organization.id, %{
                 "name" => "employee_extended_info",
                 "description" => "Extended employee information"
               })

      conn = get(conn, ~p"/#{organization.slug}/.well-known/openid-configuration")
      response = json_response(conn, 200)

      assert "employee_extended_info" in response["scopes_supported"]
      assert "openid" in response["scopes_supported"]
    end

    test "does not advertise custom scopes from other organizations", %{conn: conn} do
      organization = organization_fixture()
      other_org = organization_fixture()

      assert {:ok, _} =
               Authify.Accounts.create_custom_scope(other_org.id, %{
                 "name" => "other_org_scope"
               })

      conn = get(conn, ~p"/#{organization.slug}/.well-known/openid-configuration")
      response = json_response(conn, 200)

      refute "other_org_scope" in response["scopes_supported"]
    end
  end

  describe "jwks" do
    test "returns empty JWKS when no OAuth signing cert exists", %{conn: conn} do
      organization = organization_fixture()
      conn = get(conn, ~p"/#{organization.slug}/.well-known/jwks")
      response = json_response(conn, 200)

      assert response["keys"] == []
    end

    test "returns JWK with RSA key from active OAuth signing certificate", %{conn: conn} do
      organization = organization_fixture()

      # Generate an active OAuth signing certificate
      {:ok, cert} =
        Certificates.generate_certificate(organization, %{
          "usage" => "oauth_signing",
          "is_active" => true
        })

      conn = get(conn, ~p"/#{organization.slug}/.well-known/jwks")
      response = json_response(conn, 200)

      assert is_list(response["keys"])
      assert length(response["keys"]) == 1

      [jwk] = response["keys"]
      assert jwk["kty"] == "RSA"
      assert jwk["use"] == "sig"
      assert jwk["alg"] == "RS256"
      assert jwk["kid"] == to_string(cert.id)
      assert is_binary(jwk["n"])
      assert is_binary(jwk["e"])
    end

    test "does not expose SAML signing certificates in JWKS", %{conn: conn} do
      organization = organization_fixture()

      # Generate a SAML signing cert — should NOT appear in JWKS
      {:ok, _saml_cert} =
        Certificates.generate_saml_signing_certificate(organization, %{
          "is_active" => true
        })

      conn = get(conn, ~p"/#{organization.slug}/.well-known/jwks")
      response = json_response(conn, 200)

      # SAML cert is not an OAuth signing cert, so JWKS should be empty
      assert response["keys"] == []
    end

    test "returns empty JWKS when OAuth signing cert is inactive", %{conn: conn} do
      organization = organization_fixture()

      # Generate an inactive OAuth signing cert
      {:ok, _cert} =
        Certificates.generate_certificate(organization, %{
          "usage" => "oauth_signing",
          "is_active" => false
        })

      conn = get(conn, ~p"/#{organization.slug}/.well-known/jwks")
      response = json_response(conn, 200)

      assert response["keys"] == []
    end
  end

  describe "feature disabled (allow_oauth = false)" do
    test "discovery returns 404 when OAuth is disabled", %{conn: conn} do
      organization = organization_fixture()
      Authify.Configurations.set_organization_setting(organization, :allow_oauth, false)

      conn = get(conn, ~p"/#{organization.slug}/.well-known/openid-configuration")

      assert response(conn, 404) =~ "OAuth2/OIDC is not enabled"
    end

    test "jwks returns 404 when OAuth is disabled", %{conn: conn} do
      organization = organization_fixture()
      Authify.Configurations.set_organization_setting(organization, :allow_oauth, false)

      conn = get(conn, ~p"/#{organization.slug}/.well-known/jwks")

      assert response(conn, 404) =~ "OAuth2/OIDC is not enabled"
    end
  end
end
