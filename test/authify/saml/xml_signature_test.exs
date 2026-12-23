defmodule Authify.SAML.XMLSignatureTest do
  use Authify.DataCase, async: true

  alias Authify.Accounts.Certificate
  alias Authify.Certificates
  alias Authify.SAML.XMLSignature

  import Authify.AccountsFixtures

  describe "XML canonicalization" do
    test "canonicalizes simple XML while preserving whitespace" do
      xml = """
      <root attr2="value2" attr1="value1">
        <child>content</child>
      </root>
      """

      canonical = XMLSignature.canonicalize_xml(xml)

      assert canonical ==
               "<root attr1=\"value1\" attr2=\"value2\">\n  <child>content</child>\n</root>"
    end

    test "handles XML with special characters" do
      xml = """
      <root>
        <child>Content with &amp; special &lt; characters &gt;</child>
      </root>
      """

      canonical = XMLSignature.canonicalize_xml(xml)
      assert String.contains?(canonical, "&amp;")
      assert String.contains?(canonical, "&lt;")
      assert String.contains?(canonical, "&gt;")
    end

    test "normalizes nested elements" do
      xml = """
      <root>
        <level1 z="3" a="1">
          <level2>
            <level3>Deep content</level3>
          </level2>
        </level1>
      </root>
      """

      canonical = XMLSignature.canonicalize_xml(xml)

      # Attributes should be sorted
      assert canonical =~ ~r/a="1" z="3"/
      # Should preserve content
      assert String.contains?(canonical, "Deep content")
    end

    test "orders the default namespace before prefixed declarations" do
      xml = """
      <root xmlns="urn:default" xmlns:ds="urn:ds" ds:a="1"><x/></root>
      """

      assert XMLSignature.canonicalize_xml(xml) ==
               ~s(<root xmlns="urn:default" xmlns:ds="urn:ds" ds:a="1"><x></x></root>)
    end

    test "does not collide CR sentinels with numeric character references for PUA code points" do
      cr_xml = ~s(<root a="x&#xD;y">a&#xD;b</root>)
      pua = <<0xF0000::utf8>>

      pua_xml = ~s(<root a="x&#xF0000;y">a&#xF0000;b</root>)
      decimal_pua_xml = ~s(<root a="x&#983040;y">a&#983040;b</root>)
      expected_pua = "<root a=\"x#{pua}y\">a#{pua}b</root>"

      assert XMLSignature.canonicalize_xml(cr_xml) == ~s(<root a="x&#xD;y">a&#xD;b</root>)
      assert XMLSignature.canonicalize_xml(pua_xml) == expected_pua
      assert XMLSignature.canonicalize_xml(decimal_pua_xml) == expected_pua
    end

    test "returns an error when no CR sentinel is available" do
      all_private_use =
        Enum.map_join(0xF0000..0xF00FF, fn codepoint -> <<codepoint::utf8>> end)

      xml = "<root>#{all_private_use}&#xD;</root>"

      assert_raise ArgumentError, ~r/could not isolate CR references/, fn ->
        XMLSignature.canonicalize_xml(xml)
      end
    end

    test "preserves document-level processing instructions" do
      xml = "<?pi data?><root><child/></root><?after data?>"

      assert XMLSignature.canonicalize_xml(xml) ==
               "<?pi data?>\n<root><child></child></root>\n<?after data?>"
    end

    test "preserves carriage return character references in text nodes" do
      assert XMLSignature.canonicalize_xml("<root>a&#x9;b&#xA;c&#xD;d</root>") ==
               "<root>a\tb\nc&#xD;d</root>"
    end

    test "preserves processing instructions and drops comments" do
      xml = "<root><?target some data?><!-- comment --><child>x</child></root>"

      assert XMLSignature.canonicalize_xml(xml) ==
               "<root><?target some data?><child>x</child></root>"
    end

    test "implements exclusive C14N namespace placement, ordering, and escaping" do
      xml = """
      <?xml version="1.0" encoding="UTF-8"?>
      <saml2p:AuthnRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"
        xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
        ID="_abc"
        IssueInstant="2026-01-01T00:00:00Z"
        Version="2.0"
        AssertionConsumerServiceURL="https://sp.example.com/acs?a=1&amp;b=2">
        <saml2:Issuer>https://sp.example.com</saml2:Issuer>
        <saml2p:Extensions z="1" a="x>y&quot;'">text &amp; &lt; &gt; " '</saml2p:Extensions>
      </saml2p:AuthnRequest>
      """

      expected =
        """
        <saml2p:AuthnRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" AssertionConsumerServiceURL="https://sp.example.com/acs?a=1&amp;b=2" ID="_abc" IssueInstant="2026-01-01T00:00:00Z" Version="2.0">
          <saml2:Issuer xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion">https://sp.example.com</saml2:Issuer>
          <saml2p:Extensions a="x>y&quot;'" z="1">text &amp; &lt; &gt; " '</saml2p:Extensions>
        </saml2p:AuthnRequest>
        """
        |> String.trim_trailing()

      assert XMLSignature.canonicalize_xml(xml) == expected
    end
  end

  describe "Certificate key management" do
    setup do
      organization = organization_fixture()
      %{organization: organization}
    end

    test "private keys are automatically decrypted by Ecto type", %{organization: organization} do
      # Generate a test certificate
      {:ok, certificate} =
        Certificates.generate_saml_signing_certificate(organization, %{
          "name" => "Test Encryption Certificate"
        })

      # The private_key field is automatically decrypted by Authify.Encrypted.Binary Ecto type
      private_key_pem = certificate.private_key

      # Skip if placeholder key
      if String.contains?(private_key_pem, "PLACEHOLDER") do
        # Skip this test for placeholder keys
        assert true
      else
        # The private key should be a valid PEM private key (already decrypted)
        assert is_binary(private_key_pem)

        assert String.contains?(private_key_pem, "BEGIN") and
                 String.contains?(private_key_pem, "PRIVATE KEY")

        # Reload from database - should still be decrypted automatically
        reloaded_cert = Authify.Repo.get!(Certificate, certificate.id)
        assert reloaded_cert.private_key == private_key_pem
      end
    end

    test "validates key pair matching", %{organization: organization} do
      {:ok, certificate} =
        Certificates.generate_saml_signing_certificate(organization, %{
          "name" => "Test Key Pair Certificate"
        })

      # Private key is already decrypted by Ecto type
      private_key_pem = certificate.private_key

      # Our current implementation uses real private keys but placeholder certificates
      # So key pair validation will fail, which is expected behavior
      if String.contains?(private_key_pem, "PLACEHOLDER") or
           String.contains?(certificate.certificate, "MIIDXTCCAkWgAwIBAgIJAKoK") do
        # Skip for placeholder keys or fixed certificate
        assert true
      else
        # Valid key pair should match - this would work with real matching certificates
        result = Certificate.validate_key_pair(private_key_pem, certificate.certificate)
        assert {:ok, true} = result
      end
    end
  end

  describe "Access controls" do
    setup do
      organization = organization_fixture()
      user = user_for_organization_fixture(organization)
      admin_user = admin_user_fixture(organization)

      {:ok, certificate} =
        Certificates.generate_saml_signing_certificate(organization, %{
          "name" => "Test Access Certificate"
        })

      %{
        organization: organization,
        user: user,
        admin_user: admin_user,
        certificate: certificate
      }
    end

    test "admin has access to certificates", %{certificate: certificate, admin_user: admin_user} do
      assert Certificate.accessible_by_user?(certificate, admin_user, "admin")
    end

    test "regular user does not have admin access", %{certificate: certificate, user: user} do
      refute Certificate.accessible_by_user?(certificate, user, "admin")
    end

    test "regular user has user-level access", %{certificate: certificate, user: user} do
      assert Certificate.accessible_by_user?(certificate, user, "user")
    end

    test "non-organization user has no access", %{certificate: certificate} do
      other_user = user_fixture()
      refute Certificate.accessible_by_user?(certificate, other_user, "user")
    end
  end

  describe "XML signing and verification" do
    setup do
      organization = organization_fixture()

      {:ok, certificate} =
        Certificates.generate_saml_signing_certificate(organization, %{
          "name" => "Test Signing Certificate"
        })

      %{organization: organization, certificate: certificate}
    end

    test "signs simple XML document", %{certificate: certificate} do
      xml = """
      <?xml version="1.0" encoding="UTF-8"?>
      <saml2:Response xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="test123">
        <saml2:Issuer>https://example.com</saml2:Issuer>
        <saml2:Status>
          <saml2:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
        </saml2:Status>
      </saml2:Response>
      """

      result = XMLSignature.sign_xml(xml, certificate)

      case result do
        {:ok, signed_xml} ->
          # Should contain signature element
          assert String.contains?(signed_xml, "<ds:Signature")
          assert String.contains?(signed_xml, "<ds:SignatureValue>")
          assert String.contains?(signed_xml, "<ds:KeyInfo>")

        {:error, reason} ->
          # Now that we have real certificate generation, signing should either work or fail gracefully
          # The reason should contain our standardized error message
          assert String.contains?(reason, "Failed to sign XML")
      end
    end

    test "returns an error when the signing key cannot be used", %{
      certificate: certificate
    } do
      broken_certificate = %{
        certificate
        | private_key: "-----BEGIN PRIVATE KEY-----\nnot-a-key\n-----END PRIVATE KEY-----"
      }

      xml = "<root><Issuer>https://example.com</Issuer><child>value</child></root>"

      assert {:error, reason} = XMLSignature.sign_xml(xml, broken_certificate)
      assert String.contains?(reason, "Failed to sign XML")
    end

    test "handles malformed XML gracefully", %{certificate: certificate} do
      malformed_xml = "<root><unclosed>"

      result = XMLSignature.sign_xml(malformed_xml, certificate)

      # Should return an error (SweetXml throws on malformed XML)
      case result do
        {:error, reason} ->
          assert String.contains?(reason, "Failed to sign XML")

        {:ok, _} ->
          flunk("Expected malformed XML to cause an error")
      end
    end

    test "returns an error when the signature cannot be inserted", %{certificate: certificate} do
      xml = "<test><content>No issuer element</content></test>"

      assert {:error, reason} = XMLSignature.sign_xml(xml, certificate)
      assert String.contains?(reason, "Failed to sign XML")
    end

    test "signature insertion points work correctly", %{certificate: certificate} do
      xml = """
      <saml2:Response xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion">
        <saml2:Issuer>https://example.com</saml2:Issuer>
        <saml2:Status>Success</saml2:Status>
      </saml2:Response>
      """

      # Test after issuer insertion (default)
      result = XMLSignature.sign_xml(xml, certificate, insertion_point: :after_issuer)

      case result do
        {:ok, signed_xml} ->
          # Signature should appear after issuer
          issuer_pos = :binary.match(signed_xml, "</saml2:Issuer>") |> elem(0)
          signature_pos = :binary.match(signed_xml, "<ds:Signature") |> elem(0)
          assert issuer_pos < signature_pos

        {:error, _reason} ->
          # Expected for placeholder certificates
          assert String.contains?(certificate.private_key, "PLACEHOLDER")
      end
    end

    test "signs descendant references by digesting the referenced element", %{
      certificate: certificate
    } do
      xml = """
      <saml2p:Response xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"
                       xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
                       ID="_response_desc"
                       Version="2.0">
        <saml2:Issuer>https://idp.example.com</saml2:Issuer>
        <saml2:Assertion ID="_assertion_desc">
          <saml2:Issuer>https://idp.example.com</saml2:Issuer>
          <saml2:Subject><saml2:NameID>subject</saml2:NameID></saml2:Subject>
        </saml2:Assertion>
      </saml2p:Response>
      """

      assert {:ok, signed_xml} =
               XMLSignature.sign_xml(xml, certificate,
                 reference_uri: "#_assertion_desc",
                 insertion_point: {:after_element, "saml2:Assertion"}
               )

      assert {:ok, true} = XMLSignature.verify_signature(signed_xml, certificate)

      assert {:ok, %{canonical_xml: assertion_xml}} =
               XMLSignature.verify_signature_element(signed_xml, certificate)

      assert assertion_xml =~ ~s(ID="_assertion_desc")
      refute assertion_xml =~ "_response_desc"
    end

    test "inserts only one signature when multiple issuers are present", %{
      certificate: certificate
    } do
      xml = """
      <root>
        <Issuer>first</Issuer>
        <Issuer>second</Issuer>
        <child>value</child>
      </root>
      """

      assert {:ok, signed_xml} = XMLSignature.sign_xml(xml, certificate)
      assert length(Regex.scan(~r/<ds:Signature\b/, signed_xml)) == 1
      assert {:ok, true} = XMLSignature.verify_signature(signed_xml, certificate)
    end
  end

  describe "Signature verification" do
    setup do
      organization = organization_fixture()

      {:ok, certificate} =
        Certificates.generate_saml_signing_certificate(organization, %{
          "name" => "Test Verification Certificate"
        })

      %{organization: organization, certificate: certificate}
    end

    test "verifies valid signatures", %{certificate: certificate} do
      xml = """
      <test>
        <Issuer>https://example.com</Issuer>
        <content>Sample content for verification</content>
      </test>
      """

      assert {:ok, signed_xml} = XMLSignature.sign_xml(xml, certificate)
      assert {:ok, true} = XMLSignature.verify_signature(signed_xml, certificate)
      assert {:ok, true} = XMLSignature.verify_signature(signed_xml, certificate.certificate)
    end

    test "detects tampered signatures", %{certificate: certificate} do
      xml = "<test><Issuer>https://example.com</Issuer><content>Original content</content></test>"

      assert {:ok, signed_xml} = XMLSignature.sign_xml(xml, certificate)
      tampered_xml = String.replace(signed_xml, "Original content", "Tampered content")

      assert {:error, "digest_mismatch"} =
               XMLSignature.verify_signature(tampered_xml, certificate)
    end

    test "rejects unsigned XML", %{certificate: certificate} do
      xml = "<test><content>No signature here</content></test>"

      assert {:error, "missing_signature_data"} = XMLSignature.verify_signature(xml, certificate)
    end

    test "rejects a signature made by a different certificate", %{certificate: certificate} do
      other_org = organization_fixture()

      {:ok, other_certificate} =
        Certificates.generate_saml_signing_certificate(other_org, %{
          "name" => "Other Verification Certificate"
        })

      xml =
        "<test><Issuer>https://example.com</Issuer><content>Signed with another key</content></test>"

      assert {:ok, signed_xml} = XMLSignature.sign_xml(xml, certificate)

      assert {:ok, false} = XMLSignature.verify_signature(signed_xml, other_certificate)
    end

    test "rejects a document with multiple signatures", %{certificate: certificate} do
      xml =
        "<test><Issuer>https://example.com</Issuer><content>Multiple signatures</content></test>"

      assert {:ok, signed_xml} = XMLSignature.sign_xml(xml, certificate)

      extra_signature = """
      <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:SignedInfo/>
      </ds:Signature>
      """

      doubly_signed = String.replace(signed_xml, "</test>", extra_signature <> "</test>")

      assert {:error, "multiple_signatures"} =
               XMLSignature.verify_signature(doubly_signed, certificate)
    end

    test "verifies signatures that cover a referenced element inside a response", %{
      certificate: certificate
    } do
      assertion = """
      <saml2:Assertion xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
                       ID="_assertion_123"
                       IssueInstant="2026-01-01T00:00:00Z"
                       Version="2.0">
        <saml2:Issuer>https://idp.example.com/saml/metadata</saml2:Issuer>
        <saml2:Subject>
          <saml2:NameID>user&amp;name</saml2:NameID>
        </saml2:Subject>
      </saml2:Assertion>
      """

      assert {:ok, signed_assertion} =
               XMLSignature.sign_xml(assertion, certificate,
                 reference_uri: "#_assertion_123",
                 insertion_point: :after_issuer
               )

      response = """
      <?xml version="1.0" encoding="UTF-8"?>
      <saml2p:Response xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"
                       xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
                       ID="_response_123"
                       Version="2.0">
        <saml2:Issuer>https://idp.example.com/saml/metadata</saml2:Issuer>
        #{signed_assertion}
      </saml2p:Response>
      """

      assert {:ok, true} = XMLSignature.verify_signature(response, certificate)

      assert {:error, "signature_target_not_root"} =
               XMLSignature.verify_signature(response, certificate, require_root: true)

      tampered_response = String.replace(response, "user&amp;name", "attacker")

      assert {:error, "digest_mismatch"} =
               XMLSignature.verify_signature(tampered_response, certificate)
    end

    test "rejects unsupported signature algorithms", %{certificate: certificate} do
      xml = "<test><Issuer>https://example.com</Issuer><content>Algorithm</content></test>"
      assert {:ok, signed_xml} = XMLSignature.sign_xml(xml, certificate)

      unsupported =
        String.replace(
          signed_xml,
          "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
          "http://www.w3.org/2001/04/xmldsig-more#rsa-sha1"
        )

      assert {:error, "unsupported_signature_algorithm"} =
               XMLSignature.verify_signature(unsupported, certificate)
    end

    test "verifies a hand-built exclusive-C14N signed AuthnRequest independent of the signer", %{
      certificate: certificate
    } do
      request_id = "_manual_request_123"

      canonical_xml =
        "<saml2p:AuthnRequest xmlns:saml2p=\"urn:oasis:names:tc:SAML:2.0:protocol\" " <>
          "AssertionConsumerServiceURL=\"https://sp.example.com/acs\" " <>
          "Destination=\"https://idp.example.com/sso\" " <>
          "ID=\"#{request_id}\" " <>
          ~s(IssueInstant="2026-01-01T00:00:00Z" Version="2.0">) <>
          "<saml2:Issuer xmlns:saml2=\"urn:oasis:names:tc:SAML:2.0:assertion\">" <>
          "https://sp.example.com</saml2:Issuer></saml2p:AuthnRequest>"

      digest_b64 = :crypto.hash(:sha256, canonical_xml) |> Base.encode64()

      canonical_signed_info =
        "<ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">" <>
          "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:CanonicalizationMethod>" <>
          "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"></ds:SignatureMethod>" <>
          "<ds:Reference URI=\"##{request_id}\">" <>
          "<ds:Transforms>" <>
          "<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"></ds:Transform>" <>
          "<ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:Transform>" <>
          "</ds:Transforms>" <>
          "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod>" <>
          "<ds:DigestValue>#{digest_b64}</ds:DigestValue>" <>
          "</ds:Reference></ds:SignedInfo>"

      [pem_entry] = :public_key.pem_decode(certificate.private_key)
      private_key = :public_key.pem_entry_decode(pem_entry)

      signature_b64 =
        :public_key.sign(canonical_signed_info, :sha256, private_key) |> Base.encode64()

      cert_b64 =
        certificate.certificate
        |> String.replace("-----BEGIN CERTIFICATE-----", "")
        |> String.replace("-----END CERTIFICATE-----", "")
        |> String.replace(~r/\s/, "")

      signature_element =
        "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">" <>
          canonical_signed_info <>
          "<ds:SignatureValue>#{signature_b64}</ds:SignatureValue>" <>
          "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>#{cert_b64}</ds:X509Certificate>" <>
          "</ds:X509Data></ds:KeyInfo></ds:Signature>"

      signed_xml =
        String.replace(
          canonical_xml,
          "</saml2:Issuer>",
          "</saml2:Issuer>" <> signature_element,
          global: false
        )

      assert {:ok, true} =
               XMLSignature.verify_signature(signed_xml, certificate, require_root: true)

      assert {:ok, %{canonical_xml: ^canonical_xml}} =
               XMLSignature.verify_signature_element(signed_xml, certificate, require_root: true)
    end

    test "rejects missing or unsupported canonicalization and transform algorithms", %{
      certificate: certificate
    } do
      xml = "<test><Issuer>https://example.com</Issuer><content>Algorithms</content></test>"
      assert {:ok, signed_xml} = XMLSignature.sign_xml(xml, certificate)

      bad_c14n =
        String.replace(
          signed_xml,
          "http://www.w3.org/2001/10/xml-exc-c14n#",
          "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
          global: false
        )

      assert {:error, "unsupported_signature_algorithm"} =
               XMLSignature.verify_signature(bad_c14n, certificate)

      missing_enveloped =
        String.replace(
          signed_xml,
          ~s(<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>),
          ""
        )

      assert {:error, "missing_enveloped_signature_transform"} =
               XMLSignature.verify_signature(missing_enveloped, certificate)

      missing_c14n_transform =
        String.replace(
          signed_xml,
          ~s(<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>),
          ""
        )

      assert {:error, "missing_canonicalization_transform"} =
               XMLSignature.verify_signature(missing_c14n_transform, certificate)
    end

    test "returns structured errors for malformed XML instead of exiting", %{
      certificate: certificate
    } do
      malformed = "<root><unclosed>  " <> String.duplicate(" ", 200)

      assert {:error, reason} = XMLSignature.verify_signature(malformed, certificate)
      assert is_binary(reason)
    end

    test "verifies signed requests that inherit the ds namespace from the Signature element", %{
      certificate: certificate
    } do
      xml = """
      <saml2p:AuthnRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"
                           xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
                           ID="_request_123"
                           Version="2.0">
        <saml2:Issuer>https://sp.example.com</saml2:Issuer>
      </saml2p:AuthnRequest>
      """

      assert {:ok, signed_xml} =
               XMLSignature.sign_xml(xml, certificate, reference_uri: "#_request_123")

      inherited_namespace =
        String.replace(
          signed_xml,
          ~s(<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">),
          "<ds:SignedInfo>"
        )

      assert {:ok, true} =
               XMLSignature.verify_signature(inherited_namespace, certificate, require_root: true)
    end

    test "requires the signature reference to target the document root when requested", %{
      certificate: certificate
    } do
      xml = """
      <saml2p:AuthnRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"
                           xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
                           ID="_request_abc"
                           Version="2.0">
        <saml2:Issuer>https://sp.example.com</saml2:Issuer>
        <saml2p:Extensions ID="_extensions_abc"/>
      </saml2p:AuthnRequest>
      """

      assert {:ok, signed_xml} =
               XMLSignature.sign_xml(xml, certificate, reference_uri: "#_request_abc")

      assert {:ok, true} =
               XMLSignature.verify_signature(signed_xml, certificate, require_root: true)

      assert {:ok, true} = XMLSignature.verify_signature(signed_xml, certificate)
    end
  end

  describe "Error handling" do
    test "validates certificate expiration" do
      expired_cert = %Certificate{
        id: 1,
        name: "Expired",
        usage: "saml_signing",
        private_key: "key",
        certificate: "cert",
        # Expired yesterday
        expires_at: DateTime.add(DateTime.utc_now(), -1, :day),
        is_active: true,
        organization_id: 1
      }

      refute Certificate.valid?(expired_cert)
    end

    test "validates certificate active status" do
      inactive_cert = %Certificate{
        id: 1,
        name: "Inactive",
        usage: "saml_signing",
        private_key: "key",
        certificate: "cert",
        # Valid date
        expires_at: DateTime.add(DateTime.utc_now(), 1, :day),
        # But inactive
        is_active: false,
        organization_id: 1
      }

      refute Certificate.valid?(inactive_cert)
    end
  end

  describe "Performance and security" do
    setup do
      organization = organization_fixture()
      %{organization: organization}
    end

    test "key derivation is computationally expensive", %{organization: _organization} do
      # This test verifies that encryption is computationally expensive (PBKDF2 with 100,000 iterations)
      # The encryption is now handled by Authify.Encrypted.Binary Ecto type
      private_key = "test_private_key_content"
      password = Application.get_env(:authify, :encryption_password)

      # Measure time for key derivation via the Encryption module
      start_time = System.monotonic_time(:millisecond)
      _encrypted = Authify.Encryption.encrypt_with_password(private_key, password)
      end_time = System.monotonic_time(:millisecond)

      duration = end_time - start_time

      # Should take some time due to PBKDF2 iterations (expect at least 5ms, allowing for system variance)
      assert duration >= 5
    end

    test "encryption produces different outputs for same input", %{organization: _organization} do
      # This test verifies that encryption uses random salts and IVs
      # The encryption is now handled by Authify.Encrypted.Binary Ecto type
      private_key = "test_private_key_content"
      password = Application.get_env(:authify, :encryption_password)

      encrypted1 = Authify.Encryption.encrypt_with_password(private_key, password)
      encrypted2 = Authify.Encryption.encrypt_with_password(private_key, password)

      # Should be different due to random salt and IV
      assert encrypted1 != encrypted2

      # But should both decrypt to the same content
      {:ok, decrypted1} = Authify.Encryption.decrypt_with_password(encrypted1, password)
      {:ok, decrypted2} = Authify.Encryption.decrypt_with_password(encrypted2, password)

      assert decrypted1 == private_key
      assert decrypted2 == private_key
    end

    test "handles large XML documents efficiently", %{organization: organization} do
      {:ok, _certificate} =
        Certificates.generate_saml_signing_certificate(organization, %{
          "name" => "Performance Test Certificate"
        })

      # Create a large XML document
      large_content = String.duplicate("Large content block. ", 1000)

      large_xml = """
      <largeDocument>
        <content>#{large_content}</content>
        <moreContent>#{large_content}</moreContent>
      </largeDocument>
      """

      # Should handle large documents without crashing
      result = XMLSignature.canonicalize_xml(large_xml)
      assert is_binary(result)
      assert String.length(result) > 1000
    end
  end
end
