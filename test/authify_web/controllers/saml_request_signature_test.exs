defmodule AuthifyWeb.SAMLRequestSignatureTest do
  use AuthifyWeb.ConnCase, async: true

  import Authify.AccountsFixtures

  alias Authify.SAML
  alias Authify.SAML.XMLSignature
  alias AuthifyTest.SAMLServiceProvider

  setup do
    organization = organization_fixture()
    user = user_for_organization_fixture(organization)
    sp = SAMLServiceProvider.new(organization)

    %{organization: organization, user: user, sp: sp}
  end

  describe "sign_requests enforcement" do
    test "accepts a valid signed AuthnRequest when sign_requests is required", %{
      organization: organization,
      user: user,
      sp: sp
    } do
      {:ok, {encoded_request, _request_id}} = SAMLServiceProvider.build_authn_request(sp)

      conn =
        build_conn()
        |> log_in_user(user)
        |> get(~p"/#{organization.slug}/saml/sso", %{"SAMLRequest" => encoded_request})

      assert redirected_to(conn) =~ "/#{organization.slug}/saml/continue/"
    end

    test "rejects an unsigned AuthnRequest when sign_requests is required", %{
      organization: organization,
      user: user,
      sp: sp
    } do
      unsigned_request =
        """
        <?xml version="1.0" encoding="UTF-8"?>
        <saml2p:AuthnRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"
                             xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
                             ID="_unsigned_request"
                             IssueInstant="2026-01-01T00:00:00Z"
                             Version="2.0"
                             AssertionConsumerServiceURL="#{sp.acs_url}">
          <saml2:Issuer>#{sp.entity_id}</saml2:Issuer>
        </saml2p:AuthnRequest>
        """
        |> Base.encode64()

      conn =
        build_conn()
        |> log_in_user(user)
        |> get(~p"/#{organization.slug}/saml/sso", %{"SAMLRequest" => unsigned_request})

      assert response(conn, 400) =~ "Invalid SAML request signature"
      assert response(conn, 400) =~ "missing_signature_data"
    end

    test "rejects a tampered signed AuthnRequest", %{
      organization: organization,
      user: user,
      sp: sp
    } do
      {:ok, {encoded_request, _request_id}} = SAMLServiceProvider.build_authn_request(sp)

      tampered_request =
        encoded_request
        |> Base.decode64!()
        |> String.replace(sp.acs_url, "https://attacker.example.com/saml/acs")
        |> Base.encode64()

      conn =
        build_conn()
        |> log_in_user(user)
        |> get(~p"/#{organization.slug}/saml/sso", %{"SAMLRequest" => tampered_request})

      assert response(conn, 400) =~ "Invalid SAML request signature"
      assert response(conn, 400) =~ "digest_mismatch"
    end

    test "rejects a request signed with a different certificate", %{
      organization: organization,
      user: user,
      sp: sp
    } do
      other_sp = SAMLServiceProvider.new(organization)
      request_id = "_wrong_key_#{System.unique_integer([:positive])}"

      unsigned_xml = """
      <?xml version="1.0" encoding="UTF-8"?>
      <saml2p:AuthnRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"
                           xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
                           ID="#{request_id}"
                           IssueInstant="2026-01-01T00:00:00Z"
                           Version="2.0"
                           AssertionConsumerServiceURL="#{sp.acs_url}">
        <saml2:Issuer>#{sp.entity_id}</saml2:Issuer>
      </saml2p:AuthnRequest>
      """

      signing_certificate = %Authify.Accounts.Certificate{
        id: 0,
        certificate: other_sp.certificate,
        private_key: other_sp.private_key,
        usage: "saml_signing"
      }

      {:ok, signed_xml} = XMLSignature.sign_xml(unsigned_xml, signing_certificate)
      encoded_request = Base.encode64(signed_xml)

      conn =
        build_conn()
        |> log_in_user(user)
        |> get(~p"/#{organization.slug}/saml/sso", %{"SAMLRequest" => encoded_request})

      assert response(conn, 400) =~ "Invalid SAML request signature"
    end

    test "rejects signed requests when the service provider has no certificate configured", %{
      organization: organization,
      user: user,
      sp: sp
    } do
      {:ok, sp_record} = SAML.update_service_provider(sp.sp_record, %{certificate: nil})
      assert is_nil(sp_record.certificate)

      {:ok, {encoded_request, _request_id}} = SAMLServiceProvider.build_authn_request(sp)

      conn =
        build_conn()
        |> log_in_user(user)
        |> get(~p"/#{organization.slug}/saml/sso", %{"SAMLRequest" => encoded_request})

      assert response(conn, 400) =~ "no certificate configured"
    end

    test "accepts an unsigned AuthnRequest when sign_requests is not required", %{
      organization: organization,
      user: user,
      sp: sp
    } do
      {:ok, _sp_record} = SAML.update_service_provider(sp.sp_record, %{sign_requests: false})

      unsigned_request =
        """
        <?xml version="1.0" encoding="UTF-8"?>
        <saml2p:AuthnRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"
                             xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
                             ID="_unsigned_allowed"
                             IssueInstant="2026-01-01T00:00:00Z"
                             Version="2.0"
                             AssertionConsumerServiceURL="#{sp.acs_url}">
          <saml2:Issuer>#{sp.entity_id}</saml2:Issuer>
        </saml2p:AuthnRequest>
        """
        |> Base.encode64()

      conn =
        build_conn()
        |> log_in_user(user)
        |> get(~p"/#{organization.slug}/saml/sso", %{"SAMLRequest" => unsigned_request})

      assert redirected_to(conn) =~ "/#{organization.slug}/saml/continue/"
    end
  end
end
