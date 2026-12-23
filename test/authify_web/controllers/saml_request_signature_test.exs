defmodule AuthifyWeb.SAMLRequestSignatureTest do
  use AuthifyWeb.ConnCase, async: true

  import Authify.AccountsFixtures
  import Authify.SAMLFixtures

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

    test "accepts a signed HTTP-Redirect AuthnRequest and RelayState", %{
      organization: organization,
      user: user,
      sp: sp
    } do
      {:ok, redirect} =
        SAMLServiceProvider.build_redirect_authn_request(sp, relay_state: "redirect-state")

      conn =
        build_conn()
        |> log_in_user(user)
        |> get("#{~p"/#{organization.slug}/saml/sso"}?#{redirect.query}")

      assert redirected_to(conn) =~ "/#{organization.slug}/saml/continue/"
    end

    test "rejects a tampered HTTP-Redirect AuthnRequest or RelayState", %{
      organization: organization,
      user: user,
      sp: sp
    } do
      {:ok, redirect} =
        SAMLServiceProvider.build_redirect_authn_request(sp, relay_state: "redirect-state")

      tampered_query =
        String.replace(redirect.query, "RelayState=redirect-state", "RelayState=tampered")

      conn =
        build_conn()
        |> log_in_user(user)
        |> get("#{~p"/#{organization.slug}/saml/sso"}?#{tampered_query}")

      assert response(conn, 400) =~ "Invalid SAML request signature"
    end

    test "rejects duplicate Signature query parameters", %{
      organization: organization,
      user: user,
      sp: sp
    } do
      {:ok, redirect} = SAMLServiceProvider.build_redirect_authn_request(sp)

      query = redirect.query <> "&Signature=AAAAAAAAAAA%3D"

      conn =
        build_conn()
        |> log_in_user(user)
        |> get("#{~p"/#{organization.slug}/saml/sso"}?#{query}")

      assert response(conn, 400) =~ "Invalid SAML request signature"
      assert response(conn, 400) =~ "duplicate Signature parameter"
    end

    test "rejects an unsigned deflated HTTP-Redirect AuthnRequest when signatures are required",
         %{
           organization: organization,
           user: user,
           sp: sp
         } do
      {:ok, redirect} = SAMLServiceProvider.build_redirect_authn_request(sp, sign: false)

      conn =
        build_conn()
        |> log_in_user(user)
        |> get("#{~p"/#{organization.slug}/saml/sso"}?#{redirect.query}")

      assert response(conn, 400) =~ "Invalid SAML request signature"
    end

    test "accepts an unsigned deflated HTTP-Redirect AuthnRequest when signatures are not required",
         %{
           organization: organization,
           user: user,
           sp: sp
         } do
      {:ok, _sp_record} = SAML.update_service_provider(sp.sp_record, %{sign_requests: false})
      {:ok, redirect} = SAMLServiceProvider.build_redirect_authn_request(sp, sign: false)

      conn =
        build_conn()
        |> log_in_user(user)
        |> get("#{~p"/#{organization.slug}/saml/sso"}?#{redirect.query}")

      assert redirected_to(conn) =~ "/#{organization.slug}/saml/continue/"
    end

    test "rejects a replayed signed AuthnRequest", %{
      organization: organization,
      user: user,
      sp: sp
    } do
      {:ok, {encoded_request, _request_id}} = SAMLServiceProvider.build_authn_request(sp)

      first =
        build_conn()
        |> log_in_user(user)
        |> get(~p"/#{organization.slug}/saml/sso", %{"SAMLRequest" => encoded_request})

      assert redirected_to(first) =~ "/#{organization.slug}/saml/continue/"

      second =
        build_conn()
        |> log_in_user(user)
        |> get(~p"/#{organization.slug}/saml/sso", %{"SAMLRequest" => encoded_request})

      assert response(second, 400) =~ "request has already been used"
    end

    test "rejects an unsigned LogoutRequest when sign_requests is required", %{
      organization: organization,
      user: user,
      sp: sp
    } do
      session = saml_session_fixture(%{user: user, service_provider: sp.sp_record})

      unsigned_logout =
        """
        <saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"
                              xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
                              ID="_unsigned_logout"
                              IssueInstant="2026-01-01T00:00:00Z"
                              Version="2.0">
          <saml2:Issuer>#{sp.entity_id}</saml2:Issuer>
          <saml2:NameID>subject</saml2:NameID>
          <saml2p:SessionIndex>#{session.session_id}</saml2p:SessionIndex>
        </saml2p:LogoutRequest>
        """
        |> Base.encode64()

      conn =
        build_conn()
        |> log_in_user(user)
        |> get(~p"/#{organization.slug}/saml/slo", %{"SAMLRequest" => unsigned_logout})

      assert response(conn, 400) =~ "Invalid SAML request signature"

      refreshed = SAML.get_session(session.session_id)
      assert DateTime.compare(refreshed.expires_at, DateTime.utc_now()) == :gt
    end

    test "accepts a signed HTTP-Redirect LogoutRequest", %{
      organization: organization,
      user: user,
      sp: sp
    } do
      session = saml_session_fixture(%{user: user, service_provider: sp.sp_record})

      {:ok, redirect} =
        SAMLServiceProvider.build_redirect_logout_request(sp, session.session_id)

      conn =
        build_conn()
        |> log_in_user(user)
        |> get("#{~p"/#{organization.slug}/saml/slo"}?#{redirect.query}")

      assert response(conn, 200) =~ "SAML Logout Response"

      refreshed = SAML.get_session(session.session_id)
      assert DateTime.compare(refreshed.expires_at, DateTime.utc_now()) in [:lt, :eq]
    end

    test "handles malformed XML requests without crashing", %{
      organization: organization,
      user: user,
      sp: sp
    } do
      malformed = Base.encode64("<root><unclosed>  " <> String.duplicate(" ", 200))

      conn =
        build_conn()
        |> log_in_user(user)
        |> get(~p"/#{organization.slug}/saml/sso", %{"SAMLRequest" => malformed})

      assert response(conn, 400) =~ "Invalid SAML request"

      _ = sp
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

    test "ignores POST body overrides for a signed HTTP-Redirect SSO request", %{
      organization: organization,
      user: user,
      sp: sp
    } do
      {:ok, redirect} =
        SAMLServiceProvider.build_redirect_authn_request(sp, relay_state: "signed-relay")

      body_request_id = "_body_override_#{System.unique_integer([:positive])}"

      body_xml = """
      <saml2p:AuthnRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"
                           xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
                           ID="#{body_request_id}"
                           IssueInstant="2026-01-01T00:00:00Z"
                           Version="2.0"
                           ForceAuthn="true"
                           AssertionConsumerServiceURL="#{sp.acs_url}">
        <saml2:Issuer>#{sp.entity_id}</saml2:Issuer>
      </saml2p:AuthnRequest>
      """

      conn =
        build_conn()
        |> log_in_user(user)
        |> post("#{~p"/#{organization.slug}/saml/sso"}?#{redirect.query}", %{
          "SAMLRequest" => Base.encode64(body_xml),
          "RelayState" => "body-relay"
        })

      continue_path = redirected_to(conn)
      assert continue_path =~ "/#{organization.slug}/saml/continue/"
      session_id = continue_path |> String.split("/") |> List.last()

      session = SAML.get_session(session_id)
      assert session.request_id == redirect.request_id
      assert session.relay_state == "signed-relay"
      refute session.request_id == body_request_id
    end

    test "ignores POST body overrides for a signed HTTP-Redirect SLO request", %{
      organization: organization,
      user: user,
      sp: sp
    } do
      session = saml_session_fixture(%{user: user, service_provider: sp.sp_record})

      {:ok, redirect} =
        SAMLServiceProvider.build_redirect_logout_request(sp, session.session_id,
          relay_state: "signed-logout-relay"
        )

      body_logout =
        """
        <saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"
                              xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
                              ID="_body_logout_override"
                              IssueInstant="2026-01-01T00:00:00Z"
                              Version="2.0">
          <saml2:Issuer>https://unknown-sp.example.com</saml2:Issuer>
          <saml2:NameID>subject</saml2:NameID>
          <saml2p:SessionIndex>other-session</saml2p:SessionIndex>
        </saml2p:LogoutRequest>
        """
        |> Base.encode64()

      conn =
        build_conn()
        |> log_in_user(user)
        |> post("#{~p"/#{organization.slug}/saml/slo"}?#{redirect.query}", %{
          "SAMLRequest" => body_logout,
          "RelayState" => "body-logout-relay"
        })

      assert response(conn, 200) =~ "SAML Logout Response"
      assert response(conn, 200) =~ "signed-logout-relay"
      refute response(conn, 200) =~ "body-logout-relay"
    end
  end
end
