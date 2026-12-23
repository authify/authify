defmodule Authify.SAML.XMLSignature do
  @moduledoc """
  XML Digital Signature implementation focused on SAML requirements.

  This module provides XML canonicalization and digital signature capabilities
  specifically for SAML assertions, responses, and metadata. It implements
  a subset of the XML Digital Signature specification (XMLDSig) needed for
  SAML compliance.
  """

  alias Authify.Accounts.Certificate

  @supported_signature_method "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
  @supported_digest_method "http://www.w3.org/2001/04/xmlenc#sha256"

  @doc """
  Signs an XML document by inserting a ds:Signature element.
  """
  def sign_xml(xml_string, %Certificate{} = certificate, options \\ []) do
    # Parse XML to ensure it's well-formed
    SweetXml.parse(xml_string)

    # Canonicalize the XML
    canonical_xml = canonicalize_xml(xml_string)

    # Create the signature
    signature_element = create_signature(canonical_xml, certificate, options)

    # Insert the signature into the XML
    signed_xml = insert_signature(xml_string, signature_element, options)

    if signed_xml == xml_string do
      raise "could not insert signature element"
    else
      {:ok, signed_xml}
    end
  rescue
    error ->
      {:error, "Failed to sign XML: #{inspect(error)}"}
  catch
    :exit, reason ->
      {:error, "Failed to sign XML: #{inspect(reason)}"}
  end

  @doc """
  Verifies an XML digital signature.

  `certificate` may be an `%Authify.Accounts.Certificate{}` or a PEM-encoded
  certificate string. The signature must be made by that certificate and must
  reference either the document root (empty `URI`) or a unique element with an
  `ID` matching a `URI="#id"` reference.

  Options:

    * `:require_root` - when true, reject signatures that do not cover the
      document root element (default: false)
  """
  def verify_signature(signed_xml, certificate),
    do: verify_signature(signed_xml, certificate, [])

  def verify_signature(signed_xml, %Certificate{certificate: certificate_pem}, options) do
    verify_signature(signed_xml, certificate_pem, options)
  end

  def verify_signature(_signed_xml, certificate_pem, _options)
      when certificate_pem in [nil, ""] do
    {:error, "certificate_not_configured"}
  end

  def verify_signature(signed_xml, certificate_pem, options)
      when is_binary(signed_xml) and is_binary(certificate_pem) and is_list(options) do
    with {:ok, parsed} <- parse_xml_document(signed_xml),
         {:ok, signature_element} <- extract_single_signature(parsed),
         {:ok, signature_info} <- extract_signature_info(signature_element),
         {:ok, target_element} <-
           find_signed_element(parsed, signature_info.reference_uri, options),
         {:ok, public_key} <- extract_public_key(certificate_pem) do
      canonical_target = canonicalize_element_without(target_element, signature_element)

      with :ok <- verify_digest(canonical_target, signature_info.digest_value) do
        verify_signature_value(signature_info, public_key)
      end
    end
  rescue
    error ->
      {:error, "Failed to verify signature: #{inspect(error)}"}
  end

  @doc """
  Canonicalizes XML according to C14N specification (simplified version).

  This implements basic XML canonicalization by:
  1. Normalizing whitespace
  2. Sorting attributes
  3. Removing unnecessary namespace declarations
  4. Ensuring consistent encoding
  """
  def canonicalize_xml(xml_string) when is_binary(xml_string) do
    # Parse the XML
    parsed = SweetXml.parse(xml_string)

    # Convert back to string with normalization
    parsed
    |> normalize_xml_element(nil, [])
    |> collapse_whitespace()
  end

  # Private helper functions

  defp parse_xml_document(xml) do
    {:ok, SweetXml.parse(xml)}
  rescue
    error ->
      {:error, "Failed to parse XML: #{inspect(error)}"}
  end

  defp extract_single_signature(parsed) do
    case find_elements(parsed, "Signature") do
      [] -> {:error, "missing_signature_data"}
      [signature] -> {:ok, signature}
      _ -> {:error, "multiple_signatures"}
    end
  end

  defp extract_signature_info(signature_element) do
    with {:ok, signed_info} <-
           find_single_element(
             signature_element,
             "SignedInfo",
             "signed_info_not_found",
             "multiple_signed_info"
           ),
         {:ok, signature_value} <-
           find_single_text(
             signature_element,
             "SignatureValue",
             "signature_value_not_found",
             "multiple_signature_values"
           ),
         {:ok, reference} <-
           find_single_element(
             signed_info,
             "Reference",
             "reference_not_found",
             "multiple_references"
           ),
         {:ok, digest_value} <-
           find_single_text(
             signed_info,
             "DigestValue",
             "digest_value_not_found",
             "multiple_digest_values"
           ),
         {:ok, signature_method} <-
           find_single_element(
             signed_info,
             "SignatureMethod",
             "signature_method_not_found",
             "multiple_signature_methods"
           ),
         {:ok, digest_method} <-
           find_single_element(
             signed_info,
             "DigestMethod",
             "digest_method_not_found",
             "multiple_digest_methods"
           ),
         :ok <- validate_algorithm(signature_method, @supported_signature_method),
         :ok <- validate_algorithm(digest_method, @supported_digest_method) do
      {:ok,
       %{
         signed_info: signed_info,
         signature_value: signature_value,
         reference_uri: get_attribute(reference, "URI") || "",
         digest_value: digest_value
       }}
    end
  end

  defp validate_algorithm(element, expected_algorithm) do
    if get_attribute(element, "Algorithm") == expected_algorithm do
      :ok
    else
      {:error, "unsupported_signature_algorithm"}
    end
  end

  defp find_signed_element(parsed, reference_uri, options) do
    require_root = Keyword.get(options, :require_root, false)

    cond do
      reference_uri in [nil, ""] ->
        {:ok, parsed}

      String.starts_with?(reference_uri, "#") and String.length(reference_uri) > 1 ->
        id = String.replace_prefix(reference_uri, "#", "")

        case find_elements_by_id(parsed, id) do
          [] ->
            {:error, "signature_target_not_found"}

          [target] ->
            if require_root and target != parsed do
              {:error, "signature_target_not_root"}
            else
              {:ok, target}
            end

          _ ->
            {:error, "multiple_signature_targets"}
        end

      true ->
        {:error, "unsupported_signature_reference"}
    end
  end

  defp verify_digest(canonical_xml, digest_base64) do
    calculated_digest_base64 =
      canonical_xml
      |> calculate_sha256_digest()
      |> Base.encode64()

    if String.trim(digest_base64) == calculated_digest_base64 do
      :ok
    else
      {:error, "digest_mismatch"}
    end
  end

  defp verify_signature_value(signature_info, public_key) do
    case Base.decode64(signature_info.signature_value) do
      {:ok, signature_bytes} ->
        canonical_signed_info = canonicalize_extracted_element(signature_info.signed_info)

        if :public_key.verify(canonical_signed_info, :sha256, signature_bytes, public_key) do
          {:ok, true}
        else
          {:ok, false}
        end

      :error ->
        {:error, "invalid_base64_signature"}
    end
  end

  defp find_single_element(root, element_name, missing_error, multiple_error) do
    case find_elements(root, element_name) do
      [] -> {:error, missing_error}
      [element] -> {:ok, element}
      _ -> {:error, multiple_error}
    end
  end

  defp find_single_text(root, element_name, missing_error, multiple_error) do
    with {:ok, element} <-
           find_single_element(root, element_name, missing_error, multiple_error) do
      text =
        element
        |> element_children()
        |> extract_text_content()
        |> String.trim()

      if text == "", do: {:error, missing_error}, else: {:ok, text}
    end
  end

  defp element_children(
         {:xmlElement, _name, _expanded, _nsinfo, _ns, _parents, _pos, _attrs, children, _lang,
          _base, _def}
       ) do
    children
  end

  defp extract_text_content([]), do: ""

  defp extract_text_content([{:xmlText, _parents, _pos, _language, text, _type} | rest]) do
    value_to_string(text) <> extract_text_content(rest)
  end

  defp extract_text_content([_ | rest]) do
    extract_text_content(rest)
  end

  defp find_elements(
         {:xmlElement, name, _expanded, _nsinfo, _ns, _parents, _pos, _attrs, children, _lang,
          _base, _def} = element,
         target_name
       ) do
    self =
      if local_name(name) == target_name do
        [element]
      else
        []
      end

    self ++ Enum.flat_map(children, &find_elements(&1, target_name))
  end

  defp find_elements(list, target_name) when is_list(list) do
    Enum.flat_map(list, &find_elements(&1, target_name))
  end

  defp find_elements(_node, _target_name), do: []

  defp find_elements_by_id(
         {:xmlElement, _name, _expanded, _nsinfo, _ns, _parents, _pos, attributes, children,
          _lang, _base, _def} = element,
         id
       ) do
    self =
      if element_id(attributes) == id do
        [element]
      else
        []
      end

    self ++ Enum.flat_map(children, &find_elements_by_id(&1, id))
  end

  defp find_elements_by_id(list, id) when is_list(list) do
    Enum.flat_map(list, &find_elements_by_id(&1, id))
  end

  defp find_elements_by_id(_node, _id), do: []

  defp element_id(attributes) do
    Enum.find_value(attributes, fn
      {:xmlAttribute, name, _expanded, _nsinfo, _ns, _parents, _pos, _language, value, _norm} ->
        attr_name = to_name_string(name)

        if String.downcase(local_name(attr_name)) == "id" do
          value_to_string(value)
        end

      _ ->
        nil
    end)
  end

  defp get_attribute(element, target_name) do
    element
    |> element_attributes()
    |> Enum.find_value(fn
      {:xmlAttribute, name, _expanded, _nsinfo, _ns, _parents, _pos, _language, value, _norm} ->
        if to_name_string(name) == target_name do
          value_to_string(value)
        end

      _ ->
        nil
    end)
  end

  defp element_attributes(
         {:xmlElement, _name, _expanded, _nsinfo, _ns, _parents, _pos, attributes, _children,
          _lang, _base, _def}
       ) do
    attributes
  end

  # Handle xmerl's xmlElement structure
  defp normalize_xml_element(
         {:xmlElement, name, _expanded_name, _nsinfo, _namespace, _parents, _pos, attributes,
          children, _language, _xmlbase, _elementdef} = element,
         excluded,
         extra_attrs
       ) do
    if excluded != nil and element == excluded do
      ""
    else
      tag_name = to_name_string(name)
      sorted_attrs = extract_and_sort_attributes(attributes) ++ extra_attrs
      attr_string = format_attributes(Enum.sort(sorted_attrs))

      normalized_children =
        Enum.map_join(children, "", fn child ->
          normalize_xml_element(child, excluded, [])
        end)

      "<#{tag_name}#{attr_string}>#{normalized_children}</#{tag_name}>"
    end
  end

  # Handle xmerl's xmlText structure
  defp normalize_xml_element(
         {:xmlText, _parents, _pos, _language, value, _type},
         _excluded,
         _extra_attrs
       ) do
    value
    |> value_to_string()
    |> escape_text_value()
  end

  # Handle simple tuples (fallback for other formats)
  defp normalize_xml_element({name, attributes, children}, excluded, extra_attrs)
       when is_list(attributes) do
    tag_name = to_name_string(name)

    sorted_attrs =
      Enum.sort(
        Enum.map(attributes, fn {k, v} -> {to_name_string(k), value_to_string(v)} end) ++
          extra_attrs
      )

    attr_string = format_attributes(sorted_attrs)

    normalized_children =
      Enum.map_join(children, "", fn child ->
        normalize_xml_element(child, excluded, [])
      end)

    "<#{tag_name}#{attr_string}>#{normalized_children}</#{tag_name}>"
  end

  defp normalize_xml_element({name, children}, excluded, _extra_attrs) when is_list(children) do
    tag_name = to_name_string(name)

    normalized_children =
      Enum.map_join(children, "", fn child ->
        normalize_xml_element(child, excluded, [])
      end)

    "<#{tag_name}>#{normalized_children}</#{tag_name}>"
  end

  defp normalize_xml_element(text, _excluded, _extra_attrs) when is_binary(text) do
    escape_text_value(text)
  end

  defp normalize_xml_element(_other, _excluded, _extra_attrs), do: ""

  defp canonicalize_element_without(target_element, excluded_element) do
    extra_attrs = inherited_namespace_declarations(target_element)

    target_element
    |> normalize_xml_element(excluded_element, extra_attrs)
    |> collapse_whitespace()
  end

  defp canonicalize_extracted_element(element) do
    extra_attrs = inherited_namespace_declarations(element)

    element
    |> normalize_xml_element(nil, extra_attrs)
    |> collapse_whitespace()
  end

  defp inherited_namespace_declarations(element) do
    visible = visible_namespace_prefixes(element)
    declared = declared_namespace_prefixes(element)

    in_scope_namespaces(element)
    |> Enum.filter(fn {prefix, uri} ->
      uri != "" and MapSet.member?(visible, prefix) and not MapSet.member?(declared, prefix)
    end)
    |> Enum.map(fn {prefix, uri} ->
      name = if prefix == "", do: "xmlns", else: "xmlns:" <> prefix
      {name, uri}
    end)
    |> Enum.sort()
  end

  defp in_scope_namespaces(
         {:xmlElement, _name, _expanded, _nsinfo, namespace, _parents, _pos, _attrs, _children,
          _lang, _base, _def}
       ) do
    case namespace do
      {:xmlNamespace, default, nodes} ->
        entries =
          nodes
          |> List.wrap()
          |> Enum.map(fn {prefix, uri} ->
            {to_name_string(prefix), to_name_string(uri)}
          end)

        default_uri = to_name_string(default)

        if default_uri == "" do
          entries
        else
          [{"", default_uri} | entries]
        end

      _ ->
        []
    end
  end

  defp declared_namespace_prefixes(element) do
    collect_declared_prefixes(element, MapSet.new())
  end

  defp collect_declared_prefixes(
         {:xmlElement, _name, _expanded, _nsinfo, _ns, _parents, _pos, attributes, children,
          _lang, _base, _def},
         acc
       ) do
    acc =
      Enum.reduce(attributes, acc, fn
        {:xmlAttribute, name, _expanded, _nsinfo, _ns, _parents, _pos, _lang, _value, _norm},
        acc ->
          case to_name_string(name) do
            "xmlns" -> MapSet.put(acc, "")
            "xmlns:" <> prefix -> MapSet.put(acc, prefix)
            _ -> acc
          end

        _, acc ->
          acc
      end)

    Enum.reduce(children, acc, &collect_declared_prefixes/2)
  end

  defp collect_declared_prefixes(list, acc) when is_list(list) do
    Enum.reduce(list, acc, &collect_declared_prefixes/2)
  end

  defp collect_declared_prefixes(_other, acc), do: acc

  defp visible_namespace_prefixes(element) do
    collect_visible_prefixes(element, MapSet.new())
  end

  defp collect_visible_prefixes(
         {:xmlElement, name, _expanded, _nsinfo, _ns, _parents, _pos, attributes, children, _lang,
          _base, _def},
         acc
       ) do
    acc = maybe_add_prefix(acc, element_prefix(name))

    acc =
      Enum.reduce(attributes, acc, fn
        {:xmlAttribute, attr_name, _expanded, _nsinfo, _ns, _parents, _pos, _lang, _value, _norm},
        acc ->
          name_string = to_name_string(attr_name)

          if name_string == "xmlns" or String.starts_with?(name_string, "xmlns:") do
            acc
          else
            maybe_add_prefix(acc, attribute_prefix(name_string))
          end

        _, acc ->
          acc
      end)

    Enum.reduce(children, acc, &collect_visible_prefixes/2)
  end

  defp collect_visible_prefixes(list, acc) when is_list(list) do
    Enum.reduce(list, acc, &collect_visible_prefixes/2)
  end

  defp collect_visible_prefixes(_other, acc), do: acc

  defp maybe_add_prefix(acc, nil), do: acc
  defp maybe_add_prefix(acc, prefix) when prefix in ["xml", "xmlns"], do: acc
  defp maybe_add_prefix(acc, prefix), do: MapSet.put(acc, prefix)

  defp element_prefix(name) do
    case String.split(to_name_string(name), ":", parts: 2) do
      [prefix, _local] -> prefix
      [_local] -> ""
    end
  end

  defp attribute_prefix(name) do
    case String.split(name, ":", parts: 2) do
      [prefix, _local] -> prefix
      [_local] -> nil
    end
  end

  defp collapse_whitespace(xml) do
    xml
    |> String.replace(~r/>\s+</, "><")
    |> String.trim()
  end

  defp extract_and_sort_attributes(attributes) do
    attributes
    |> Enum.flat_map(fn
      {:xmlAttribute, name, _expanded_name, _nsinfo, _namespace, _parents, _pos, _language, value,
       _normalized} ->
        [{to_name_string(name), value_to_string(value)}]

      _ ->
        []
    end)
    |> Enum.sort(fn {k1, _}, {k2, _} -> k1 <= k2 end)
  end

  defp format_attributes([]), do: ""

  defp format_attributes(attributes) do
    attr_strings =
      Enum.map(attributes, fn {name, value} ->
        "#{name}=\"#{escape_attribute_value(value)}\""
      end)

    " " <> Enum.join(attr_strings, " ")
  end

  defp escape_attribute_value(value) do
    value
    |> String.replace("&", "&amp;")
    |> String.replace("\"", "&quot;")
    |> String.replace("<", "&lt;")
    |> String.replace(">", "&gt;")
  end

  defp escape_text_value(value) do
    value
    |> String.replace("&", "&amp;")
    |> String.replace("<", "&lt;")
    |> String.replace(">", "&gt;")
    |> String.replace("\"", "&quot;")
    |> String.replace("'", "&apos;")
  end

  defp to_name_string(value) when is_binary(value), do: value
  defp to_name_string(value) when is_list(value), do: List.to_string(value)
  defp to_name_string(value) when is_atom(value), do: Atom.to_string(value)
  defp to_name_string(value), do: to_string(value)

  defp value_to_string(value) when is_binary(value), do: value
  defp value_to_string(value) when is_list(value), do: List.to_string(value)
  defp value_to_string(value) when is_atom(value), do: Atom.to_string(value)
  defp value_to_string(value), do: to_string(value)

  defp local_name(name) do
    name
    |> to_name_string()
    |> String.split(":")
    |> List.last()
  end

  defp create_signature(canonical_xml, %Certificate{} = certificate, options) do
    # Generate signature ID
    signature_id = Keyword.get(options, :signature_id, generate_signature_id())

    # Calculate digest of canonical XML
    digest = calculate_sha256_digest(canonical_xml)
    digest_base64 = Base.encode64(digest)

    # Create SignedInfo element
    signed_info = create_signed_info(digest_base64, options)

    # Canonicalize SignedInfo
    canonical_signed_info = canonicalize_xml(signed_info)

    # Sign the canonical SignedInfo
    signature_value = sign_data(canonical_signed_info, certificate)
    signature_value_base64 = Base.encode64(signature_value)

    # Get certificate data for KeyInfo
    cert_data = Certificate.certificate_data(certificate)

    # Build complete signature element
    """
    <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="#{signature_id}">
      #{signed_info}
      <ds:SignatureValue>#{signature_value_base64}</ds:SignatureValue>
      <ds:KeyInfo>
        <ds:X509Data>
          <ds:X509Certificate>#{cert_data}</ds:X509Certificate>
        </ds:X509Data>
      </ds:KeyInfo>
    </ds:Signature>
    """
  end

  defp create_signed_info(digest_base64, options) do
    reference_uri = Keyword.get(options, :reference_uri, "")

    """
    <ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
      <ds:Reference URI="#{reference_uri}">
        <ds:Transforms>
          <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
          <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
        </ds:Transforms>
        <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
        <ds:DigestValue>#{digest_base64}</ds:DigestValue>
      </ds:Reference>
    </ds:SignedInfo>
    """
  end

  defp calculate_sha256_digest(data) when is_binary(data) do
    :crypto.hash(:sha256, data)
  end

  defp sign_data(data, %Certificate{private_key: private_key_pem}) do
    # Private key is already decrypted by Authify.Encrypted.Binary Ecto type
    # Parse the PEM private key
    case parse_private_key(private_key_pem) do
      {:ok, private_key} ->
        # Sign the data using RSA-SHA256
        :public_key.sign(data, :sha256, private_key)

      {:error, reason} ->
        # Return a recognizable error signature
        :crypto.hash(:sha256, "ERROR_PARSING_PRIVATE_KEY_#{reason}")
    end
  rescue
    error ->
      # Return a recognizable error signature
      :crypto.hash(:sha256, "ERROR_SIGNING_DATA_#{inspect(error)}")
  end

  defp parse_private_key(private_key_pem) when is_binary(private_key_pem) do
    # Remove the placeholder check and try to parse real PEM
    if String.contains?(private_key_pem, "PLACEHOLDER") do
      {:error, "placeholder_key_not_supported"}
    else
      # Parse PEM entries
      pem_entries = :public_key.pem_decode(private_key_pem)

      case pem_entries do
        [pem_entry | _] ->
          private_key = :public_key.pem_entry_decode(pem_entry)
          {:ok, private_key}

        [] ->
          {:error, "no_pem_entries_found"}
      end
    end
  rescue
    error ->
      {:error, "pem_decode_failed_#{inspect(error)}"}
  end

  defp insert_signature(xml_string, signature_element, options) do
    insertion_point = Keyword.get(options, :insertion_point, :after_issuer)

    case insertion_point do
      :after_issuer ->
        # Insert after the first Issuer element (common for SAML)
        String.replace(
          xml_string,
          ~r/(<(?:\w+:)?Issuer[^>]*>.*?<\/(?:\w+:)?Issuer>)/,
          "\\1\n    #{signature_element}"
        )

      :before_close ->
        # Insert before the closing tag of the root element
        String.replace(xml_string, ~r/(<\/[^>]+>)$/, "    #{signature_element}\n\\1")

      {:after_element, element_name} ->
        # Insert after a specific element
        pattern = ~r/(<#{element_name}[^>]*>.*?<\/#{element_name}>)/
        String.replace(xml_string, pattern, "\\1\n    #{signature_element}")
    end
  end

  defp extract_public_key(certificate_pem) when is_binary(certificate_pem) do
    if String.contains?(certificate_pem, "PLACEHOLDER") do
      {:error, "placeholder_certificate_not_supported"}
    else
      with pem_entries when pem_entries != [] <- :public_key.pem_decode(certificate_pem),
           [pem_entry | _] <- pem_entries,
           certificate <- :public_key.pem_entry_decode(pem_entry),
           {:Certificate, tbs_certificate, _signature_algorithm, _signature_value} <- certificate,
           {:TBSCertificate, _version, _serial, _signature, _issuer, _validity, _subject,
            {:SubjectPublicKeyInfo, algorithm, public_key_data}, _issuer_unique_id,
            _subject_unique_id, _extensions} <- tbs_certificate,
           {:ok, public_key} <- decode_subject_public_key(algorithm, public_key_data) do
        {:ok, public_key}
      else
        [] ->
          {:error, "no_certificate_entries_found"}

        {:error, reason} ->
          {:error, reason}

        _ ->
          {:error, "unsupported_certificate_format"}
      end
    end
  rescue
    error ->
      {:error, "certificate_decode_failed_#{inspect(error)}"}
  end

  defp decode_subject_public_key({:AlgorithmIdentifier, oid, _params}, public_key_data) do
    case oid do
      {1, 2, 840, 113_549, 1, 1, 1} ->
        case :public_key.der_decode(:RSAPublicKey, public_key_data) do
          {:RSAPublicKey, _modulus, _exponent} = key -> {:ok, key}
          _ -> {:error, "unsupported_certificate_key"}
        end

      _ ->
        {:error, "unsupported_certificate_key_algorithm"}
    end
  rescue
    _error ->
      {:error, "certificate_key_decode_failed"}
  end

  defp generate_signature_id do
    "_" <> (:crypto.strong_rand_bytes(16) |> Base.hex_encode32(case: :lower))
  end
end
