defmodule Authify.SAML.XMLTest do
  use Authify.DataCase, async: true

  import Authify.AccountsFixtures
  import Authify.SAMLFixtures
  import SweetXml

  alias Authify.SAML
  alias Authify.SAML.XML
  alias Authify.SAML.XMLSignature

  describe "generated SAML XML escaping" do
    test "escapes request, service provider, and attribute values in signed responses" do
      organization = organization_fixture()

      {:ok, certificate} =
        Authify.Certificates.generate_saml_signing_certificate(organization, %{
          "name" => "Escaping Test Signing Certificate",
          "is_active" => true
        })

      malicious_name = ~s(John<&>"'</saml2:AttributeValue>)
      user = user_for_organization_fixture(organization, %{"first_name" => malicious_name})

      malicious_attr_name = ~s(name"><Evil/>&)

      sp =
        service_provider_fixture(%{
          organization: organization,
          entity_id: ~s(https://sp.example.com/entity?a=1&b="2"),
          acs_url: ~s(https://sp.example.com/acs?x=1&y="2"),
          attribute_mapping: Jason.encode!(%{malicious_attr_name => "{{first_name}}"}),
          sign_assertions: true
        })

      request_id = ~s(_req"><saml2:Evil/>)
      subject_id = ~s(sub<jec>&"t)

      session =
        saml_session_fixture(%{
          user: user,
          service_provider: sp,
          request_id: request_id,
          subject_id: subject_id
        })

      assert {:ok, response} = SAML.generate_saml_response(session, sp, user, sign: true)

      assert {:ok, _parsed} = parse_xml(response)
      assert {:ok, true} = XMLSignature.verify_signature(response, certificate)
      assert xpath(response, ~x"//saml2p:Response/@InResponseTo"s) == request_id
      assert xpath(response, ~x"//saml2p:Response/@Destination"s) == sp.acs_url
      assert xpath(response, ~x"//saml2:NameID/text()"s) == subject_id
      assert xpath(response, ~x"//saml2:SubjectConfirmationData/@InResponseTo"s) == request_id
      assert xpath(response, ~x"//saml2:SubjectConfirmationData/@Recipient"s) == sp.acs_url
      assert xpath(response, ~x"//saml2:Audience/text()"s) == sp.entity_id
      assert xpath(response, ~x"//saml2:Attribute/@Name"s) == malicious_attr_name
      assert xpath(response, ~x"//saml2:AttributeValue/text()"s) == malicious_name

      refute response =~ "<saml2:Evil"
      refute response =~ ~s(</saml2:AttributeValue></saml2:AttributeValue>)
      assert response =~ "John&lt;&amp;&gt;&quot;&apos;&lt;/saml2:AttributeValue&gt;"
    end

    test "escapes logout request and response values" do
      organization = organization_fixture()
      sp = service_provider_fixture(%{organization: organization})

      session =
        saml_session_fixture(%{
          service_provider: sp,
          subject_id: ~s(sub<jec>&"t),
          session_id: ~s(sess<ion>&"id)
        })

      assert {:ok, logout_request, _request_id} = XML.generate_logout_request(session, sp)
      assert {:ok, _parsed} = parse_xml(logout_request)
      assert xpath(logout_request, ~x"//saml2:NameID/text()"s) == session.subject_id
      assert xpath(logout_request, ~x"//saml2p:SessionIndex/text()"s) == session.session_id

      parsed_request = %{request_id: ~s(_logout"><Evil/>)}
      assert {:ok, logout_response} = XML.generate_logout_response(parsed_request, sp)
      assert {:ok, _parsed} = parse_xml(logout_response)

      assert xpath(logout_response, ~x"//saml2p:LogoutResponse/@InResponseTo"s) ==
               parsed_request.request_id

      refute logout_request =~ "<Evil"
      refute logout_response =~ "<Evil"
    end

    test "escapes metadata entity and endpoint URLs" do
      organization = organization_fixture()
      malicious_slug = ~s(org"><Evil/>&)

      metadata = %{organization | slug: malicious_slug}
      assert {:ok, xml} = XML.generate_metadata(metadata)
      assert {:ok, _parsed} = parse_xml(xml)

      base_url = AuthifyWeb.Endpoint.url()

      assert xpath(xml, ~x"//md:EntityDescriptor/@entityID"s) ==
               "#{base_url}/#{malicious_slug}/saml/metadata"

      locations =
        xml
        |> xpath(~x"//md:SingleSignOnService/@Location"l)
        |> Enum.map(&to_string/1)

      assert locations == List.duplicate("#{base_url}/#{malicious_slug}/saml/sso", 2)
      refute xml =~ "<Evil"
    end
  end

  describe "request parsing" do
    test "accepts line-wrapped Base64 SAML requests" do
      encoded =
        Authify.SAMLFixtures.sample_saml_request()
        |> Base.encode64()
        |> String.codepoints()
        |> Enum.chunk_every(40)
        |> Enum.map_join("\n", &Enum.join/1)

      assert {:ok, request} = SAML.parse_saml_request(encoded)
      assert is_binary(request.request_id)
    end

    test "accepts Base64 SAML requests with a UTF-8 BOM" do
      xml = <<0xEF, 0xBB, 0xBF>> <> Authify.SAMLFixtures.sample_saml_request()

      assert {:ok, request} = SAML.parse_saml_request(Base.encode64(xml))
      assert is_binary(request.request_id)
    end
  end

  describe "SAML response signing errors" do
    test "propagates signing errors instead of interpolating them into XML" do
      organization = organization_fixture()

      {:ok, _certificate} =
        Authify.Certificates.generate_saml_signing_certificate(organization, %{
          "name" => "Broken XML Signing Certificate",
          "is_active" => true
        })

      user = user_for_organization_fixture(organization)
      sp = service_provider_fixture(%{organization: organization, sign_assertions: true})

      session = %Authify.SAML.Session{
        session_id: "session-id",
        request_id: "_request",
        subject_id: "invalid-xml-char-" <> <<0>>,
        issued_at: DateTime.utc_now(),
        expires_at: DateTime.add(DateTime.utc_now(), 300, :second)
      }

      assert {:error, "Failed to sign SAML assertion: " <> _reason} =
               XML.generate_saml_response(session, sp, user, sign: true)
    end
  end

  describe "malformed XML handling" do
    test "parse_saml_request returns a structured error instead of exiting" do
      malformed = Base.encode64("<root><unclosed>  " <> String.duplicate(" ", 200))

      assert {:error, reason} = SAML.parse_saml_request(malformed)
      assert is_binary(reason)
    end

    test "rejects oversized raw XML SAML requests" do
      oversized = "<root>" <> String.duplicate("A", 1_100_000) <> "</root>"

      assert {:error, reason} = SAML.parse_saml_request(oversized)
      assert reason =~ "exceeds maximum size"
    end

    test "rejects oversized uncompressed Base64 SAML requests" do
      oversized = "<root>" <> String.duplicate("A", 1_100_000) <> "</root>"

      assert {:error, reason} = SAML.parse_saml_request(Base.encode64(oversized))
      assert reason =~ "exceeds maximum size"
    end

    test "accepts raw XML requests at the size limit" do
      overhead = byte_size("<root></root>")
      boundary = "<root>" <> String.duplicate("A", 1_048_576 - overhead) <> "</root>"

      assert byte_size(boundary) == 1_048_576
      assert {:error, "Missing or empty Request ID"} = SAML.parse_saml_request(boundary)
    end

    test "rejects oversized decompressed HTTP-Redirect payloads" do
      payload = String.duplicate("A", 1_100_000)
      z = :zlib.open()

      try do
        :zlib.deflateInit(z, 6, :deflated, -15, 8, :default)
        compressed = :zlib.deflate(z, payload, :finish) |> IO.iodata_to_binary()
        :zlib.deflateEnd(z)
        encoded = Base.encode64(compressed)

        assert {:error, reason} = SAML.parse_saml_request(encoded)
        assert reason =~ "exceeds maximum size"
      after
        :zlib.close(z)
      end
    end
  end

  defp parse_xml(xml) do
    {:ok, SweetXml.parse(xml)}
  rescue
    error -> {:error, error}
  end
end
