defmodule AuthifyTest.SAMLServiceProvider do
  @moduledoc false
  @endpoint AuthifyWeb.Endpoint
  import Phoenix.ConnTest
  import SweetXml

  defstruct [:private_key, :certificate, :entity_id, :acs_url, :sls_url, :org, :sp_record]

  def new(org, attrs \\ %{}) do
    private_key = X509.PrivateKey.new_rsa(2048)

    certificate =
      X509.Certificate.self_signed(
        private_key,
        "/C=US/O=Test SP/CN=Test SAML SP",
        template: :server
      )

    key_pem = X509.PrivateKey.to_pem(private_key)
    cert_pem = X509.Certificate.to_pem(certificate)

    uid = :crypto.strong_rand_bytes(8) |> Base.hex_encode32(case: :lower)
    entity_id = Map.get(attrs, :entity_id, "https://sp-#{uid}.example.com")
    acs_url = Map.get(attrs, :acs_url, "#{entity_id}/saml/acs")
    sls_url = Map.get(attrs, :sls_url, "#{entity_id}/saml/sls")

    {:ok, sp_record} =
      Authify.SAML.create_service_provider(%{
        name: Map.get(attrs, :name, "Test SP #{uid}"),
        entity_id: entity_id,
        acs_url: acs_url,
        sls_url: sls_url,
        certificate: cert_pem,
        metadata: nil,
        attribute_mapping: Jason.encode!(%{}),
        sign_requests: true,
        sign_assertions: true,
        encrypt_assertions: false,
        is_active: true,
        organization_id: org.id
      })

    %__MODULE__{
      private_key: key_pem,
      certificate: cert_pem,
      entity_id: entity_id,
      acs_url: acs_url,
      sls_url: sls_url,
      org: org,
      sp_record: sp_record
    }
  end

  def build_authn_request(%__MODULE__{} = sp) do
    request_id = generate_id()
    now = DateTime.utc_now() |> DateTime.to_iso8601()
    destination = "#{AuthifyWeb.Endpoint.url()}/#{sp.org.slug}/saml/sso"

    canonical_xml =
      "<saml2p:AuthnRequest xmlns:saml2p=\"urn:oasis:names:tc:SAML:2.0:protocol\" " <>
        "AssertionConsumerServiceURL=\"#{escape_attr(sp.acs_url)}\" " <>
        "Destination=\"#{escape_attr(destination)}\" " <>
        "ID=\"#{escape_attr(request_id)}\" " <>
        "IssueInstant=\"#{escape_attr(now)}\" " <>
        "Version=\"2.0\">" <>
        "<saml2:Issuer xmlns:saml2=\"urn:oasis:names:tc:SAML:2.0:assertion\">" <>
        "#{escape_text(sp.entity_id)}</saml2:Issuer>" <>
        "</saml2p:AuthnRequest>"

    signed_xml = sign_canonical_document(canonical_xml, sp, "")
    xml_with_declaration = ~s(<?xml version="1.0" encoding="UTF-8"?>) <> signed_xml
    {:ok, {Base.encode64(xml_with_declaration), request_id}}
  end

  def build_logout_request(%__MODULE__{} = sp, session_index) do
    request_id = generate_id()
    now = DateTime.utc_now() |> DateTime.to_iso8601()
    destination = "#{AuthifyWeb.Endpoint.url()}/#{sp.org.slug}/saml/slo"

    canonical_xml =
      "<saml2p:LogoutRequest xmlns:saml2p=\"urn:oasis:names:tc:SAML:2.0:protocol\" " <>
        "Destination=\"#{escape_attr(destination)}\" " <>
        "ID=\"#{escape_attr(request_id)}\" " <>
        "IssueInstant=\"#{escape_attr(now)}\" " <>
        "Version=\"2.0\">" <>
        "<saml2:Issuer xmlns:saml2=\"urn:oasis:names:tc:SAML:2.0:assertion\">" <>
        "#{escape_text(sp.entity_id)}</saml2:Issuer>" <>
        "<saml2:NameID xmlns:saml2=\"urn:oasis:names:tc:SAML:2.0:assertion\" " <>
        "Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:unspecified\">" <>
        "sp-logout-subject</saml2:NameID>" <>
        "<saml2p:SessionIndex>#{escape_text(session_index)}</saml2p:SessionIndex>" <>
        "</saml2p:LogoutRequest>"

    signed_xml = sign_canonical_document(canonical_xml, sp, "")
    {:ok, {Base.encode64(signed_xml), request_id}}
  end

  def build_redirect_authn_request(%__MODULE__{} = sp, opts \\ []) do
    request_id = generate_id()
    now = DateTime.utc_now() |> DateTime.to_iso8601()
    destination = "#{AuthifyWeb.Endpoint.url()}/#{sp.org.slug}/saml/sso"

    xml =
      "<saml2p:AuthnRequest xmlns:saml2p=\"urn:oasis:names:tc:SAML:2.0:protocol\" " <>
        "xmlns:saml2=\"urn:oasis:names:tc:SAML:2.0:assertion\" " <>
        ~s(ID="#{escape_attr(request_id)}" IssueInstant="#{escape_attr(now)}" ) <>
        ~s(Version="2.0" AssertionConsumerServiceURL="#{escape_attr(sp.acs_url)}" ) <>
        "Destination=\"#{escape_attr(destination)}\">" <>
        "<saml2:Issuer>#{escape_text(sp.entity_id)}</saml2:Issuer></saml2p:AuthnRequest>"

    build_redirect_request(xml, sp, request_id, opts)
  end

  def build_redirect_logout_request(%__MODULE__{} = sp, session_index, opts \\ []) do
    request_id = generate_id()
    now = DateTime.utc_now() |> DateTime.to_iso8601()
    destination = "#{AuthifyWeb.Endpoint.url()}/#{sp.org.slug}/saml/slo"

    xml =
      "<saml2p:LogoutRequest xmlns:saml2p=\"urn:oasis:names:tc:SAML:2.0:protocol\" " <>
        "xmlns:saml2=\"urn:oasis:names:tc:SAML:2.0:assertion\" " <>
        ~s(ID="#{escape_attr(request_id)}" IssueInstant="#{escape_attr(now)}" ) <>
        ~s(Version="2.0" Destination="#{escape_attr(destination)}">) <>
        "<saml2:Issuer>#{escape_text(sp.entity_id)}</saml2:Issuer>" <>
        "<saml2:NameID Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:unspecified\">" <>
        "sp-logout-subject</saml2:NameID>" <>
        "<saml2p:SessionIndex>#{escape_text(session_index)}</saml2p:SessionIndex>" <>
        "</saml2p:LogoutRequest>"

    build_redirect_request(xml, sp, request_id, opts)
  end

  def extract_response(%{resp_body: body}) do
    case Regex.run(~r/name="SAMLResponse" value="([^"]+)"/, body) do
      [_, b64] ->
        case Base.decode64(b64) do
          {:ok, xml} -> {:ok, xml}
          :error -> {:error, :invalid_base64}
        end

      nil ->
        {:error, :saml_response_not_found}
    end
  end

  # ── Private Helpers ──

  defp build_redirect_request(xml, %__MODULE__{} = sp, request_id, opts) do
    sign = Keyword.get(opts, :sign, true)
    relay_state = Keyword.get(opts, :relay_state)

    encoded_request =
      xml
      |> deflate_raw()
      |> Base.encode64()
      |> URI.encode_www_form()

    query_parts =
      ["SAMLRequest=#{encoded_request}"] ++
        if(is_binary(relay_state),
          do: ["RelayState=#{URI.encode_www_form(relay_state)}"],
          else: []
        )

    if sign do
      sig_alg = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
      encoded_sig_alg = URI.encode_www_form(sig_alg)
      signed_data = Enum.join(query_parts, "&") <> "&SigAlg=#{encoded_sig_alg}"

      [pem_entry] = :public_key.pem_decode(sp.private_key)
      private_key = :public_key.pem_entry_decode(pem_entry)

      signature_b64 =
        :public_key.sign(signed_data, :sha256, private_key) |> Base.encode64()

      query =
        Enum.join(
          query_parts ++
            ["SigAlg=#{encoded_sig_alg}", "Signature=#{URI.encode_www_form(signature_b64)}"],
          "&"
        )

      {:ok,
       %{
         query: query,
         saml_request: URI.decode_www_form(encoded_request),
         relay_state: relay_state,
         request_id: request_id
       }}
    else
      {:ok,
       %{
         query: Enum.join(query_parts, "&"),
         saml_request: URI.decode_www_form(encoded_request),
         relay_state: relay_state,
         request_id: request_id
       }}
    end
  end

  defp deflate_raw(data) do
    z = :zlib.open()

    try do
      :zlib.deflateInit(z, 6, :deflated, -15, 8, :default)
      compressed = :zlib.deflate(z, data, :finish) |> IO.iodata_to_binary()
      :zlib.deflateEnd(z)
      compressed
    after
      :zlib.close(z)
    end
  end

  # Independent exclusive-c14n signer for the compact test requests above.
  # This intentionally does not call Authify.SAML.XMLSignature.canonicalize_xml,
  # so tests exercise interoperability with a standards-shaped signer.
  defp sign_canonical_document(canonical_xml, %__MODULE__{} = sp, reference_uri) do
    digest_b64 = :crypto.hash(:sha256, canonical_xml) |> Base.encode64()

    canonical_signed_info =
      "<ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">" <>
        "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:CanonicalizationMethod>" <>
        "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"></ds:SignatureMethod>" <>
        "<ds:Reference URI=\"#{escape_attr(reference_uri)}\">" <>
        "<ds:Transforms>" <>
        "<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"></ds:Transform>" <>
        "<ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:Transform>" <>
        "</ds:Transforms>" <>
        "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod>" <>
        "<ds:DigestValue>#{digest_b64}</ds:DigestValue>" <>
        "</ds:Reference>" <>
        "</ds:SignedInfo>"

    [pem_entry] = :public_key.pem_decode(sp.private_key)
    private_key = :public_key.pem_entry_decode(pem_entry)
    sig_bytes = :public_key.sign(canonical_signed_info, :sha256, private_key)
    sig_b64 = Base.encode64(sig_bytes)

    cert_b64 =
      sp.certificate
      |> String.replace("-----BEGIN CERTIFICATE-----", "")
      |> String.replace("-----END CERTIFICATE-----", "")
      |> String.replace(~r/\s/, "")

    signature_element =
      "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">" <>
        canonical_signed_info <>
        "<ds:SignatureValue>#{sig_b64}</ds:SignatureValue>" <>
        "<ds:KeyInfo><ds:X509Data>" <>
        "<ds:X509Certificate>#{cert_b64}</ds:X509Certificate>" <>
        "</ds:X509Data></ds:KeyInfo>" <>
        "</ds:Signature>"

    String.replace(
      canonical_xml,
      "</saml2:Issuer>",
      "</saml2:Issuer>" <> signature_element,
      global: false
    )
  end

  defp escape_attr(value) do
    value
    |> to_string()
    |> String.replace("&", "&amp;")
    |> String.replace("<", "&lt;")
    |> String.replace("\"", "&quot;")
  end

  defp escape_text(value) do
    value
    |> to_string()
    |> String.replace("&", "&amp;")
    |> String.replace("<", "&lt;")
    |> String.replace(">", "&gt;")
  end

  defp generate_id do
    "_" <> (:crypto.strong_rand_bytes(20) |> Base.hex_encode32(case: :lower))
  end

  # ── Assertion Validation ──

  def validate_response(%__MODULE__{} = sp, response_xml, org, opts \\ []) do
    in_response_to = Keyword.get(opts, :in_response_to)
    verify_sig = Keyword.get(opts, :verify_signature, true)
    clock_skew = Keyword.get(opts, :clock_skew, 60)

    with {:ok, verified_xml} <- maybe_verify_signature(response_xml, org, verify_sig),
         {:ok, assertion} <- parse_assertion(verified_xml),
         :ok <- validate_not_before(assertion.not_before, clock_skew),
         :ok <- validate_not_on_or_after(assertion.not_on_or_after, clock_skew),
         :ok <- validate_audience(assertion.audience, sp.entity_id),
         :ok <- validate_recipient(assertion.recipient, sp.acs_url),
         :ok <- validate_in_response_to(assertion.in_response_to, in_response_to) do
      {:ok, assertion}
    end
  end

  def validate_logout_response(%__MODULE__{} = _sp, conn) do
    with {:ok, response_xml} <- extract_response(conn) do
      status =
        response_xml
        |> xpath(~x"//saml2p:StatusCode/@Value"s)

      case status do
        "urn:oasis:names:tc:SAML:2.0:status:Success" -> {:ok, :logged_out}
        other -> {:error, {:unexpected_status, other}}
      end
    end
  end

  # ── Private Helpers ──

  defp maybe_verify_signature(xml, _org, false), do: {:ok, xml}

  defp maybe_verify_signature(xml, org, true) do
    if String.contains?(xml, "<ds:Signature") do
      with {:ok, cert_pem} <- fetch_idp_cert(org) do
        fake_cert = %Authify.Accounts.Certificate{
          certificate: cert_pem,
          private_key: ""
        }

        case Authify.SAML.XMLSignature.verify_signature_element(xml, fake_cert) do
          {:ok, %{canonical_xml: verified_xml}} ->
            {:ok, verified_xml}

          {:error, "signature_invalid"} ->
            {:error, :signature_invalid}

          {:error, reason} ->
            {:error, {:signature_error, reason}}
        end
      end
    else
      {:ok, xml}
    end
  end

  defp fetch_idp_cert(org) do
    conn = build_conn()
    resp = get(conn, "/#{org.slug}/saml/metadata")

    body = resp.resp_body

    case Regex.run(
           ~r/<[^:]*:X509Certificate[^>]*>([\s\S]*?)<\/[^:]*:X509Certificate>/,
           body
         ) do
      [_, cert_b64] ->
        trimmed = String.trim(cert_b64)

        if trimmed == "" or String.starts_with?(trimmed, "NO_SAML") do
          {:error, :no_idp_signing_cert}
        else
          {:ok, "-----BEGIN CERTIFICATE-----\n#{trimmed}\n-----END CERTIFICATE-----"}
        end

      nil ->
        {:error, :no_idp_signing_cert}
    end
  end

  defp parse_assertion(response_xml) do
    result =
      xmap(response_xml,
        in_response_to: ~x"//saml2:SubjectConfirmationData/@InResponseTo"s,
        name_id: ~x"//saml2:NameID/text()"s,
        not_before: ~x"//saml2:Conditions/@NotBefore"s,
        not_on_or_after: ~x"//saml2:Conditions/@NotOnOrAfter"s,
        audience: ~x"//saml2:Audience/text()"s,
        recipient: ~x"//saml2:SubjectConfirmationData/@Recipient"s,
        subject_not_on_or_after: ~x"//saml2:SubjectConfirmationData/@NotOnOrAfter"s,
        session_index: ~x"//saml2:AuthnStatement/@SessionIndex"s
      )

    attributes = extract_attribute_map(response_xml)
    {:ok, Map.put(result, :attributes, attributes)}
  rescue
    _ -> {:error, :assertion_parse_failed}
  end

  defp extract_attribute_map(response_xml) do
    response_xml
    |> xpath(~x"//saml2:Attribute"l,
      name: ~x"./@Name"s,
      value: ~x"./saml2:AttributeValue/text()"s
    )
    |> Enum.into(%{}, fn %{name: name, value: value} -> {name, value} end)
  rescue
    _ -> %{}
  end

  defp validate_not_before(not_before_str, clock_skew) do
    case DateTime.from_iso8601(not_before_str) do
      {:ok, not_before, _} ->
        adjusted_now = DateTime.add(DateTime.utc_now(), clock_skew, :second)

        if DateTime.compare(not_before, adjusted_now) in [:lt, :eq],
          do: :ok,
          else: {:error, :assertion_not_yet_valid}

      _ ->
        {:error, :invalid_not_before}
    end
  end

  defp validate_not_on_or_after(not_on_or_after_str, clock_skew) do
    case DateTime.from_iso8601(not_on_or_after_str) do
      {:ok, not_on_or_after, _} ->
        adjusted_now = DateTime.add(DateTime.utc_now(), -clock_skew, :second)

        if DateTime.compare(adjusted_now, not_on_or_after) in [:lt, :eq],
          do: :ok,
          else: {:error, :assertion_expired}

      _ ->
        {:error, :invalid_not_on_or_after}
    end
  end

  defp validate_audience(audience, expected_entity_id) do
    if audience == expected_entity_id, do: :ok, else: {:error, :wrong_audience}
  end

  defp validate_recipient(recipient, expected_acs_url) do
    if recipient == expected_acs_url, do: :ok, else: {:error, :wrong_recipient}
  end

  defp validate_in_response_to(_actual, nil), do: :ok

  defp validate_in_response_to(actual, expected) do
    if actual == expected, do: :ok, else: {:error, :in_response_to_mismatch}
  end
end
