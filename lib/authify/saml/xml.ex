defmodule Authify.SAML.XML do
  @moduledoc """
  SAML XML parsing and generation utilities using proper XML libraries.
  """

  import SweetXml
  alias Authify.Accounts.User
  alias Authify.SAML.{ServiceProvider, Session, XMLSignature}

  @max_saml_bytes 1_048_576
  @max_encoded_saml_bytes 2_097_152
  @saml_size_error "SAML request exceeds maximum size"

  defguardp is_empty_list(list) when list == []

  @doc """
  Parse a SAML AuthnRequest from XML or Base64-encoded XML.
  """
  def parse_authn_request(saml_request_data) when is_binary(saml_request_data) do
    with {:ok, xml} <- decode_saml_data(saml_request_data),
         parsed_request <- parse_authn_request_xml(xml),
         :ok <- validate_authn_request_fields(parsed_request) do
      {:ok,
       %{
         request_id: parsed_request.request_id,
         issuer: parsed_request.issuer,
         acs_url: parsed_request.acs_url,
         destination: parsed_request.destination,
         force_authn: parsed_request.force_authn == "true",
         issue_instant: parsed_request.issue_instant,
         protocol_binding: parsed_request.protocol_binding,
         version: parsed_request.version,
         # RelayState comes from query params, not XML
         relay_state: nil
       }}
    end
  rescue
    error ->
      {:error, "Failed to parse SAML AuthnRequest: #{inspect(error)}"}
  catch
    :exit, reason ->
      {:error, "Failed to parse SAML AuthnRequest: #{inspect(reason)}"}

    :throw, reason ->
      {:error, "Failed to parse SAML AuthnRequest: #{inspect(reason)}"}
  end

  def parse_authn_request(nil), do: {:error, "SAML request cannot be empty"}

  @doc """
  Parse a SAML LogoutRequest from XML or Base64-encoded XML.
  """
  def parse_logout_request(saml_request_data) when is_binary(saml_request_data) do
    with {:ok, xml} <- decode_saml_data(saml_request_data),
         parsed_request <- parse_logout_request_xml(xml),
         :ok <- validate_logout_request_fields(parsed_request) do
      {:ok,
       %{
         request_id: parsed_request.request_id,
         issuer: parsed_request.issuer,
         destination: parsed_request.destination,
         name_id: parsed_request.name_id,
         name_id_format: parsed_request.name_id_format,
         session_index: parsed_request.session_index,
         issue_instant: parsed_request.issue_instant,
         version: parsed_request.version
       }}
    end
  rescue
    error ->
      {:error, "Failed to parse SAML LogoutRequest: #{inspect(error)}"}
  catch
    :exit, reason ->
      {:error, "Failed to parse SAML LogoutRequest: #{inspect(reason)}"}

    :throw, reason ->
      {:error, "Failed to parse SAML LogoutRequest: #{inspect(reason)}"}
  end

  def parse_logout_request(nil), do: {:error, "SAML logout request cannot be empty"}

  @doc """
  Verifies the signature on an incoming SAML AuthnRequest when the service
  provider requires signed requests (`sign_requests: true`).

  Returns `:ok` when the provider does not require signed requests. Otherwise
  the request must contain a valid XML signature made by the certificate
  configured on the service provider, covering the request root element.
  """
  def verify_request_signature(saml_request_data, %ServiceProvider{} = service_provider) do
    verify_request_signature(saml_request_data, service_provider, [])
  end

  def verify_request_signature(
        _saml_request_data,
        %ServiceProvider{sign_requests: false},
        _options
      ) do
    :ok
  end

  def verify_request_signature(
        _saml_request_data,
        %ServiceProvider{sign_requests: true, certificate: certificate},
        _options
      )
      when certificate in [nil, ""] do
    {:error,
     "Invalid SAML request signature: service provider requires signed requests but has no certificate configured"}
  end

  def verify_request_signature(
        saml_request_data,
        %ServiceProvider{sign_requests: true, certificate: certificate},
        options
      ) do
    if redirect_signature_present?(options) do
      verify_redirect_request_signature(certificate, options)
    else
      verify_embedded_request_signature(saml_request_data, certificate)
    end
  end

  @doc """
  Generate a SAML Response with Assertion, optionally signed.
  """
  def generate_saml_response(
        %Session{} = session,
        %ServiceProvider{} = sp,
        %User{} = user,
        options \\ []
      ) do
    response_id = generate_id()
    assertion_id = generate_id()
    now = DateTime.utc_now()
    # 5 minutes
    expires_at = DateTime.add(now, 300, :second)
    issuer_url = get_issuer_url()

    # Honor the SP's sign_assertions flag: when the SP requests signing and a
    # signing certificate is available, sign the assertion itself (not the whole
    # Response). When sign_assertions is false, issue an unsigned assertion.
    assertion_xml = build_assertion(session, sp, user, assertion_id, issuer_url, now, expires_at)

    with {:ok, assertion} <-
           sign_assertion(assertion_xml, assertion_id, sp, options) do
      saml_response = """
      <?xml version="1.0" encoding="UTF-8"?>
      <saml2p:Response xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"
                       ID="#{xml_escape(response_id)}"
                       InResponseTo="#{xml_escape(session.request_id)}"
                       IssueInstant="#{xml_escape(DateTime.to_iso8601(now))}"
                       Destination="#{xml_escape(sp.acs_url)}"
                       Version="2.0">
        <saml2:Issuer xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion">#{xml_escape(issuer_url)}</saml2:Issuer>
        <saml2p:Status>
          <saml2p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
        </saml2p:Status>
        #{assertion}
      </saml2p:Response>
      """

      {:ok, String.trim(saml_response)}
    end
  end

  defp sign_assertion(assertion_xml, assertion_id, %ServiceProvider{} = sp, options) do
    if sign_assertion?(sp, options) do
      case get_signing_certificate_struct(sp.organization_id) do
        %Authify.Accounts.Certificate{} = cert ->
          case XMLSignature.sign_xml(assertion_xml, cert,
                 reference_uri: "#" <> assertion_id,
                 insertion_point: :after_issuer
               ) do
            {:ok, signed_assertion} ->
              {:ok, signed_assertion}

            {:error, reason} ->
              {:error, "Failed to sign SAML assertion: #{reason}"}
          end

        nil ->
          {:ok, assertion_xml}
      end
    else
      {:ok, assertion_xml}
    end
  end

  # Build the (unsigned) SAML assertion element. Signing, if requested, is applied
  # separately so the assertion can be embedded into the Response as a whole.
  defp build_assertion(
         %Session{} = session,
         %ServiceProvider{} = sp,
         %User{} = user,
         assertion_id,
         issuer_url,
         now,
         expires_at
       ) do
    attributes = build_attribute_statements(user, sp)

    """
    <saml2:Assertion xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
                     ID="#{xml_escape(assertion_id)}"
                     IssueInstant="#{xml_escape(DateTime.to_iso8601(now))}"
                     Version="2.0">
      <saml2:Issuer>#{xml_escape(issuer_url)}</saml2:Issuer>
      <saml2:Subject>
        <saml2:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">#{xml_escape(session.subject_id)}</saml2:NameID>
        <saml2:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
          <saml2:SubjectConfirmationData InResponseTo="#{xml_escape(session.request_id)}"
                                         NotOnOrAfter="#{xml_escape(DateTime.to_iso8601(expires_at))}"
                                         Recipient="#{xml_escape(sp.acs_url)}"/>
        </saml2:SubjectConfirmation>
      </saml2:Subject>
      <saml2:Conditions NotBefore="#{xml_escape(DateTime.to_iso8601(now))}"
                        NotOnOrAfter="#{xml_escape(DateTime.to_iso8601(expires_at))}">
        <saml2:AudienceRestriction>
          <saml2:Audience>#{xml_escape(sp.entity_id)}</saml2:Audience>
        </saml2:AudienceRestriction>
      </saml2:Conditions>
      <saml2:AuthnStatement AuthnInstant="#{xml_escape(DateTime.to_iso8601(now))}"
                            SessionIndex="#{xml_escape(session.session_id)}">
        <saml2:AuthnContext>
          <saml2:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml2:AuthnContextClassRef>
        </saml2:AuthnContext>
      </saml2:AuthnStatement>#{if attributes != "", do: "\n          #{attributes}", else: ""}
    </saml2:Assertion>
    """
  end

  # Signing is requested when the caller opts in AND the SP's sign_assertions flag
  # is set. sign_assertions defaults to true, so assertions are signed unless the
  # SP explicitly opts out.
  defp sign_assertion?(%ServiceProvider{sign_assertions: sign_assertions}, options) do
    sign_assertions and Keyword.get(options, :sign, false)
  end

  @doc """
  Generate a SAML LogoutResponse.
  """
  def generate_logout_response(logout_request, %ServiceProvider{} = sp) do
    response_id = generate_id()
    now = DateTime.utc_now()
    issuer_url = get_issuer_url()

    # Determine destination URL - prefer SLS URL, fallback to ACS URL
    destination = sp.sls_url || sp.acs_url

    saml_response = """
    <?xml version="1.0" encoding="UTF-8"?>
    <saml2p:LogoutResponse xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"
                           ID="#{xml_escape(response_id)}"
                           InResponseTo="#{xml_escape(logout_request.request_id)}"
                           IssueInstant="#{xml_escape(DateTime.to_iso8601(now))}"
                           Destination="#{xml_escape(destination)}"
                           Version="2.0">
      <saml2:Issuer xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion">#{xml_escape(issuer_url)}</saml2:Issuer>
      <saml2p:Status>
        <saml2p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
      </saml2p:Status>
    </saml2p:LogoutResponse>
    """

    {:ok, String.trim(saml_response)}
  end

  @doc """
  Generate a SAML LogoutRequest (for IdP-initiated logout).
  """
  def generate_logout_request(%Session{} = session, %ServiceProvider{} = sp) do
    request_id = generate_id()
    now = DateTime.utc_now()
    issuer_url = get_issuer_url()

    # Determine destination URL - prefer SLS URL, fallback to ACS URL
    destination = sp.sls_url || sp.acs_url

    saml_request = """
    <?xml version="1.0" encoding="UTF-8"?>
    <saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol"
                          ID="#{xml_escape(request_id)}"
                          IssueInstant="#{xml_escape(DateTime.to_iso8601(now))}"
                          Destination="#{xml_escape(destination)}"
                          Version="2.0">
      <saml2:Issuer xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion">#{xml_escape(issuer_url)}</saml2:Issuer>
      <saml2:NameID xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
                    Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">#{xml_escape(session.subject_id)}</saml2:NameID>
      <saml2p:SessionIndex>#{xml_escape(session.session_id)}</saml2p:SessionIndex>
    </saml2p:LogoutRequest>
    """

    {:ok, String.trim(saml_request), request_id}
  end

  @doc """
  Generate SAML IdP metadata XML.
  """
  def generate_metadata(organization) do
    # Use organization-specific issuer URL and endpoints
    issuer_url = get_organization_issuer_url(organization)
    base_url = AuthifyWeb.Endpoint.url()
    org_slug = if organization, do: organization.slug, else: "global"

    # Build organization-scoped endpoint URLs
    sso_url = "#{base_url}/#{org_slug}/saml/sso"
    slo_url = "#{base_url}/#{org_slug}/saml/slo"

    metadata = """
    <?xml version="1.0" encoding="UTF-8"?>
    <md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
                         entityID="#{xml_escape(issuer_url)}">
      <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
        <md:KeyDescriptor use="signing">
          <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
            <ds:X509Data>
              #{signing_certificate_data(organization)}
            </ds:X509Data>
          </ds:KeyInfo>
        </md:KeyDescriptor>
        <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>
        <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
                                Location="#{xml_escape(sso_url)}"/>
        <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
                                Location="#{xml_escape(sso_url)}"/>
        <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
                                Location="#{xml_escape(slo_url)}"/>
        <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
                                Location="#{xml_escape(slo_url)}"/>
      </md:IDPSSODescriptor>
    </md:EntityDescriptor>
    """

    {:ok, String.trim(metadata)}
  end

  # Private helper functions

  defp redirect_signature_present?(options) do
    not is_nil(Keyword.get(options, :sig_alg)) or not is_nil(Keyword.get(options, :signature))
  end

  defp verify_embedded_request_signature(saml_request_data, certificate) do
    with {:ok, xml} <- decode_saml_data(saml_request_data),
         {:ok, true} <- XMLSignature.verify_signature(xml, certificate, require_root: true) do
      :ok
    else
      {:ok, false} ->
        {:error, "Invalid SAML request signature"}

      {:error, reason} when is_binary(reason) ->
        {:error, "Invalid SAML request signature: #{reason}"}

      {:error, _reason} ->
        {:error, "Invalid SAML request signature"}
    end
  end

  defp verify_redirect_request_signature(certificate, options) do
    case do_verify_redirect_request_signature(certificate, options) do
      :ok ->
        :ok

      {:error, "Invalid SAML request signature" <> _rest = message} ->
        {:error, message}

      {:error, reason} when is_binary(reason) ->
        {:error, "Invalid SAML request signature: #{reason}"}

      {:error, _reason} ->
        {:error, "Invalid SAML request signature"}
    end
  end

  defp do_verify_redirect_request_signature(certificate, options) do
    sig_alg = Keyword.get(options, :sig_alg)
    signature = Keyword.get(options, :signature)
    raw_query = Keyword.get(options, :raw_query)

    with :ok <- ensure_redirect_signature_params(sig_alg, signature),
         {:ok, signed_data} <- build_redirect_signed_data(options),
         {:ok, signature_b64} <- redirect_signature_value(raw_query, signature) do
      XMLSignature.verify_redirect_signature(signed_data, sig_alg, signature_b64, certificate)
    end
  end

  defp ensure_redirect_signature_params(sig_alg, signature) do
    cond do
      not is_binary(sig_alg) or sig_alg == "" ->
        {:error, "missing SigAlg parameter"}

      not is_binary(signature) or signature == "" ->
        {:error, "missing Signature parameter"}

      true ->
        :ok
    end
  end

  defp build_redirect_signed_data(options) do
    raw_query = Keyword.get(options, :raw_query)
    saml_request = Keyword.get(options, :saml_request)
    relay_state = Keyword.get(options, :relay_state)
    sig_alg = Keyword.get(options, :sig_alg)

    with {:ok, raw_saml_request} <-
           raw_parameter(raw_query, "SAMLRequest", saml_request, "SAMLRequest"),
         :ok <- ensure_present(raw_saml_request, "SAMLRequest"),
         :ok <- validate_signed_value(raw_saml_request, saml_request, "SAMLRequest"),
         {:ok, raw_sig_alg} <- raw_parameter(raw_query, "SigAlg", sig_alg, "SigAlg"),
         :ok <- ensure_present(raw_sig_alg, "SigAlg"),
         {:ok, raw_relay_state} <-
           raw_parameter(raw_query, "RelayState", relay_state, "RelayState"),
         :ok <- validate_signed_relay_state(raw_relay_state, relay_state) do
      case raw_relay_state do
        value when is_binary(value) ->
          {:ok, "SAMLRequest=#{raw_saml_request}&RelayState=#{value}&SigAlg=#{raw_sig_alg}"}

        nil ->
          {:ok, "SAMLRequest=#{raw_saml_request}&SigAlg=#{raw_sig_alg}"}
      end
    end
  end

  defp ensure_present(value, _name) when is_binary(value) and value != "", do: :ok
  defp ensure_present(_value, name), do: {:error, "missing #{name} parameter"}

  defp validate_signed_value(raw_value, expected_value, name) do
    decoded = decode_query_component(raw_value)

    if is_nil(expected_value) or decoded == expected_value do
      :ok
    else
      {:error, "signed #{name} parameter does not match request"}
    end
  end

  defp validate_signed_relay_state(raw_value, expected_value) do
    decoded = if is_binary(raw_value), do: decode_query_component(raw_value), else: nil

    if decoded == expected_value do
      :ok
    else
      {:error, "signed RelayState parameter does not match request"}
    end
  end

  defp raw_parameter(nil, _key, value, name) when is_binary(value) do
    {:ok, URI.encode_www_form(value)}
  rescue
    _error -> {:error, "invalid #{name} parameter"}
  catch
    _, _ -> {:error, "invalid #{name} parameter"}
  end

  defp raw_parameter(nil, _key, nil, _name), do: {:ok, nil}

  defp raw_parameter(raw_query, key, _fallback, name) when is_binary(raw_query) do
    values =
      raw_query
      |> String.split("&", trim: false)
      |> Enum.flat_map(fn pair ->
        case String.split(pair, "=", parts: 2) do
          [raw_key, raw_value] ->
            if decode_query_component(raw_key) == key, do: [raw_value], else: []

          [raw_key] ->
            if decode_query_component(raw_key) == key, do: [""], else: []

          _ ->
            []
        end
      end)

    case values do
      [] -> {:ok, nil}
      [value] -> {:ok, value}
      _ -> {:error, "duplicate #{name} parameter"}
    end
  end

  defp decode_query_component(value) when is_binary(value) do
    URI.decode_www_form(value)
  rescue
    _error -> value
  catch
    _, _ -> value
  end

  defp redirect_signature_value(raw_query, fallback) do
    if is_binary(raw_query) do
      case raw_parameter(raw_query, "Signature", nil, "Signature") do
        {:ok, value} when is_binary(value) and value != "" ->
          {:ok, decode_query_component(value)}

        {:ok, _value} ->
          {:error, "missing Signature parameter"}

        {:error, reason} ->
          {:error, reason}
      end
    else
      if is_binary(fallback) and fallback != "" do
        {:ok, fallback}
      else
        {:error, "missing Signature parameter"}
      end
    end
  end

  defp xml_escape(value) when is_nil(value), do: ""

  defp xml_escape(value) when is_binary(value) do
    value
    |> String.replace("&", "&amp;")
    |> String.replace("<", "&lt;")
    |> String.replace(">", "&gt;")
    |> String.replace("\"", "&quot;")
    |> String.replace("'", "&apos;")
  end

  defp xml_escape(value), do: xml_escape(to_string(value))

  defp parse_authn_request_xml(xml) do
    xml
    |> xmap(
      request_id: ~x"//saml2p:AuthnRequest/@ID"s,
      issuer: ~x"//saml2:Issuer/text()"s,
      acs_url: ~x"//saml2p:AuthnRequest/@AssertionConsumerServiceURL"s,
      destination: ~x"//saml2p:AuthnRequest/@Destination"s,
      force_authn: ~x"//saml2p:AuthnRequest/@ForceAuthn"s,
      issue_instant: ~x"//saml2p:AuthnRequest/@IssueInstant"s,
      protocol_binding: ~x"//saml2p:AuthnRequest/@ProtocolBinding"s,
      version: ~x"//saml2p:AuthnRequest/@Version"s
    )
  end

  defp validate_authn_request_fields(parsed_request) do
    cond do
      is_nil(parsed_request.request_id) or parsed_request.request_id == "" ->
        {:error, "Missing or empty Request ID"}

      is_nil(parsed_request.issuer) or parsed_request.issuer == "" ->
        {:error, "Missing or empty Issuer"}

      is_nil(parsed_request.acs_url) or parsed_request.acs_url == "" ->
        {:error, "Missing or empty AssertionConsumerServiceURL"}

      true ->
        :ok
    end
  end

  defp parse_logout_request_xml(xml) do
    xml
    |> xmap(
      request_id: ~x"//saml2p:LogoutRequest/@ID"s,
      issuer: ~x"//saml2:Issuer/text()"s,
      destination: ~x"//saml2p:LogoutRequest/@Destination"s,
      name_id: ~x"//saml2:NameID/text()"s,
      name_id_format: ~x"//saml2:NameID/@Format"s,
      session_index: ~x"//saml2p:SessionIndex/text()"s,
      issue_instant: ~x"//saml2p:LogoutRequest/@IssueInstant"s,
      version: ~x"//saml2p:LogoutRequest/@Version"s
    )
  end

  defp validate_logout_request_fields(parsed_request) do
    cond do
      is_nil(parsed_request.request_id) or parsed_request.request_id == "" ->
        {:error, "Missing or empty Request ID"}

      is_nil(parsed_request.issuer) or parsed_request.issuer == "" ->
        {:error, "Missing or empty Issuer"}

      true ->
        :ok
    end
  end

  defp decode_saml_data(data) when is_binary(data) do
    if looks_like_base64?(data) do
      decode_base64_saml(data)
    else
      validate_xml_data(data)
    end
  end

  defp looks_like_base64?(data) do
    normalized = String.replace(data, ~r/\s+/, "")

    String.match?(normalized, ~r/^[A-Za-z0-9+\/]+=*$/) and String.length(normalized) > 50
  end

  defp decode_base64_saml(data) do
    normalized = String.replace(data, ~r/\s+/, "")

    if byte_size(normalized) > @max_encoded_saml_bytes do
      {:error, @saml_size_error}
    else
      with {:ok, decoded} <- Base.decode64(normalized),
           {:ok, xml} <- decode_decoded_saml(decoded) do
        {:ok, xml}
      else
        :error ->
          {:error, "Invalid Base64 encoding"}

        {:error, reason} ->
          {:error, reason}
      end
    end
  end

  defp decode_decoded_saml(decoded) do
    decoded = strip_utf8_bom(decoded)

    cond do
      byte_size(decoded) > @max_saml_bytes ->
        {:error, @saml_size_error}

      String.starts_with?(String.trim_leading(decoded), "<") ->
        {:ok, decoded}

      true ->
        case inflate_saml(decoded) do
          {:ok, inflated} ->
            inflated = strip_utf8_bom(inflated)

            cond do
              byte_size(inflated) > @max_saml_bytes ->
                {:error, @saml_size_error}

              String.starts_with?(String.trim_leading(inflated), "<") ->
                {:ok, inflated}

              true ->
                {:error, "Decoded data is not valid XML"}
            end

          {:error, reason} ->
            {:error, reason}
        end
    end
  end

  defp strip_utf8_bom(<<"\xEF\xBB\xBF", rest::binary>>), do: rest
  defp strip_utf8_bom(data), do: data

  defp inflate_saml(data) do
    case inflate_with_window_bits(data, -15) do
      {:ok, inflated} ->
        {:ok, inflated}

      {:error, :too_large} ->
        {:error, @saml_size_error}

      {:error, _reason} ->
        case inflate_with_window_bits(data, 15) do
          {:ok, inflated} -> {:ok, inflated}
          {:error, :too_large} -> {:error, @saml_size_error}
          {:error, _reason} -> {:error, "Failed to inflate SAML request"}
        end
    end
  end

  defp inflate_with_window_bits(data, window_bits) do
    z = :zlib.open()

    try do
      :zlib.inflateInit(z, window_bits)

      case inflate_bounded(z, data, <<>>, @max_saml_bytes) do
        {:ok, inflated} ->
          :zlib.inflateEnd(z)
          {:ok, inflated}

        {:error, reason} ->
          {:error, reason}
      end
    after
      :zlib.close(z)
    end
  rescue
    _error -> {:error, "invalid deflated data"}
  catch
    _kind, _reason -> {:error, "invalid deflated data"}
  end

  defp inflate_bounded(_z, _data, acc, limit) when byte_size(acc) > limit,
    do: {:error, :too_large}

  defp inflate_bounded(z, data, acc, limit) do
    case :zlib.safeInflate(z, data) do
      {:finished, output} ->
        inflated = acc <> IO.iodata_to_binary(output)
        if byte_size(inflated) > limit, do: {:error, :too_large}, else: {:ok, inflated}

      {:continue, output} ->
        inflated = acc <> IO.iodata_to_binary(output)

        if byte_size(inflated) > limit,
          do: {:error, :too_large},
          else: inflate_bounded(z, [], inflated, limit)
    end
  end

  defp validate_xml_data(data) do
    cond do
      byte_size(data) > @max_saml_bytes ->
        {:error, @saml_size_error}

      String.contains?(data, "<") ->
        {:ok, data}

      true ->
        {:error, "Data is neither valid Base64 nor XML"}
    end
  end

  defp build_attribute_statements(%User{} = user, %ServiceProvider{} = sp) do
    attribute_mapping = ServiceProvider.decode_attribute_mapping(sp)

    if Enum.empty?(attribute_mapping) do
      ""
    else
      attribute_elements =
        Enum.map(attribute_mapping, fn {saml_attr, user_field} ->
          values = get_user_attribute(user, user_field)

          case values do
            # Multi-valued attribute (list of values)
            values when is_list(values) and not is_empty_list(values) ->
              attribute_values =
                Enum.map_join(values, "\n              ", fn value ->
                  "<saml2:AttributeValue>#{xml_escape(value)}</saml2:AttributeValue>"
                end)

              """
              <saml2:Attribute Name="#{xml_escape(saml_attr)}">
                #{attribute_values}
              </saml2:Attribute>
              """

            # Single-valued attribute
            value when is_binary(value) ->
              """
              <saml2:Attribute Name="#{xml_escape(saml_attr)}">
                <saml2:AttributeValue>#{xml_escape(value)}</saml2:AttributeValue>
              </saml2:Attribute>
              """

            # No value
            _ ->
              nil
          end
        end)
        |> Enum.filter(&(&1 != nil))
        |> Enum.join("\n          ")

      if String.trim(attribute_elements) != "" do
        "\n        <saml2:AttributeStatement>\n          #{attribute_elements}\n        </saml2:AttributeStatement>"
      else
        ""
      end
    end
  end

  defp get_user_attribute(%User{} = user, field) do
    # Always use template interpolation for consistency
    interpolate_template(field, user)
  end

  defp get_simple_user_field(%User{} = user, field) do
    case field do
      "email" -> User.get_primary_email_value(user)
      "first_name" -> user.first_name
      "last_name" -> user.last_name
      "username" -> user.username
      "groups" -> get_user_groups(user)
      _ -> get_custom_attribute_value(user, field)
    end
  end

  # Resolves a custom attribute template placeholder against the user's
  # stored values (e.g. `{{employee_id}}`). Returns `nil` when the attribute is
  # unknown or has no value, so the template interpolates as empty.
  defp get_custom_attribute_value(%User{} = user, field) do
    Authify.Accounts.user_custom_attribute_value(user, field)
  end

  defp interpolate_template(template, %User{} = user) do
    # Find all {{field_name}} patterns
    placeholders = Regex.scan(~r/\{\{([^}]+)\}\}/, template)

    # If template has only one placeholder and it's the entire template,
    # return the raw value (which could be a list) so build_attribute_statements
    # can create multiple AttributeValue elements
    case placeholders do
      [[full_match, field_name]] ->
        trimmed_field = String.trim(field_name)
        # Check if the placeholder is the entire template
        if String.trim(template) == String.trim(full_match) do
          # Single placeholder that is the entire template - return raw value
          get_simple_user_field(user, trimmed_field)
        else
          # Template has other text - interpolate as string
          interpolate_as_string(template, placeholders, user)
        end

      _ ->
        # Multiple placeholders or empty - interpolate as string
        interpolate_as_string(template, placeholders, user)
    end
  end

  defp interpolate_as_string(template, placeholders, user) do
    placeholders
    |> Enum.reduce(template, fn [full_match, field_name], acc ->
      # Trim whitespace from field name
      field_name = String.trim(field_name)
      # Get the value for this field
      value = get_simple_user_field(user, field_name)

      # Replace the placeholder with the value (or empty string if nil)
      replacement =
        case value do
          nil -> ""
          val when is_binary(val) -> val
          val when is_list(val) -> Enum.join(val, ", ")
          val -> to_string(val)
        end

      String.replace(acc, full_match, replacement)
    end)
    |> String.trim()
    |> case do
      "" -> nil
      result -> result
    end
  end

  defp get_user_groups(%User{groups: groups}) when is_list(groups) do
    # Groups are already preloaded, extract names
    Enum.map(groups, & &1.name)
  end

  defp get_user_groups(%User{} = user) do
    # Groups not preloaded, fetch them
    user = Authify.Repo.preload(user, :groups)
    Enum.map(user.groups, & &1.name)
  end

  defp generate_id do
    "_" <> (:crypto.strong_rand_bytes(20) |> Base.hex_encode32(case: :lower))
  end

  defp get_issuer_url do
    # This is the IdP's entity ID (legacy, not organization-scoped)
    AuthifyWeb.Endpoint.url() <> "/saml/metadata"
  end

  defp get_organization_issuer_url(organization) when is_nil(organization) do
    # Fallback for global/legacy
    get_issuer_url()
  end

  defp get_organization_issuer_url(organization) do
    # Organization-specific entity ID
    AuthifyWeb.Endpoint.url() <> "/#{organization.slug}/saml/metadata"
  end

  defp get_signing_certificate(nil), do: nil

  defp get_signing_certificate(organization) do
    case Authify.Certificates.get_active_saml_signing_certificate(organization) do
      %Authify.Accounts.Certificate{} = cert ->
        Authify.Accounts.Certificate.certificate_data(cert)

      nil ->
        nil
    end
  end

  # Emits the signing certificate body for metadata. When no signing certificate is
  # configured we return an empty string so the metadata still advertises a signing
  # KeyDescriptor (without an invalid empty X509Certificate element) instead of a
  # placeholder string that SPs cannot parse.
  defp signing_certificate_data(organization) do
    case get_signing_certificate(organization) do
      nil ->
        ""

      cert_data ->
        "<ds:X509Certificate>#{xml_escape(cert_data)}</ds:X509Certificate>"
    end
  end

  defp get_signing_certificate_struct(organization_id) do
    organization = %Authify.Accounts.Organization{id: organization_id}
    Authify.Certificates.get_active_saml_signing_certificate(organization)
  end
end
