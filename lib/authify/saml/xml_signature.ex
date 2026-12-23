defmodule Authify.SAML.XMLSignature do
  @moduledoc """
  XML Digital Signature implementation focused on SAML requirements.

  This module provides Exclusive XML Canonicalization (xml-exc-c14n#) and
  digital signature capabilities specifically for SAML assertions, responses,
  and requests. It implements the subset of XMLDSig needed for SAML compliance:
  RSA-SHA256 signatures, SHA-256 digests, a single enveloped signature, and
  references to the document root or a uniquely identified element.
  """

  alias Authify.Accounts.Certificate

  @supported_signature_method "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
  @supported_digest_method "http://www.w3.org/2001/04/xmlenc#sha256"
  @exclusive_c14n_method "http://www.w3.org/2001/10/xml-exc-c14n#"
  @enveloped_signature_transform "http://www.w3.org/2000/09/xmldsig#enveloped-signature"

  @doc """
  Signs an XML document by inserting a ds:Signature element.
  """
  def sign_xml(xml_string, %Certificate{} = certificate, options \\ []) do
    reference_uri = Keyword.get(options, :reference_uri, "")

    with {:ok, parsed, sentinel} <- parse_xml_document(xml_string),
         {:ok, target_element} <- resolve_signing_target(parsed, reference_uri),
         canonical_xml = canonicalize_target(target_element, nil, sentinel),
         {:ok, signature_element} <- create_signature(canonical_xml, certificate, options) do
      signed_xml = insert_signature(xml_string, signature_element, options)

      if signed_xml == xml_string do
        raise "could not insert signature element"
      else
        {:ok, signed_xml}
      end
    else
      {:error, reason} -> {:error, "Failed to sign XML: #{reason}"}
    end
  rescue
    error ->
      {:error, "Failed to sign XML: #{inspect(error)}"}
  catch
    :exit, reason ->
      {:error, "Failed to sign XML: #{inspect(reason)}"}

    :throw, reason ->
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
    case verify_signature_element(signed_xml, certificate_pem, options) do
      {:ok, _verified} -> {:ok, true}
      {:error, "signature_invalid"} -> {:ok, false}
      {:error, reason} -> {:error, reason}
    end
  end

  @doc """
  Verifies an XML digital signature and returns the verified signed element.

  Accepts the same certificate forms and options as `verify_signature/3`.
  On success returns `{:ok, %{element: xmerl_element, canonical_xml: xml}}`
  so callers can inspect the exact element covered by the signature rather
  than re-parsing an untrusted document independently.
  """
  def verify_signature_element(signed_xml, certificate),
    do: verify_signature_element(signed_xml, certificate, [])

  def verify_signature_element(signed_xml, %Certificate{certificate: certificate_pem}, options) do
    verify_signature_element(signed_xml, certificate_pem, options)
  end

  def verify_signature_element(_signed_xml, certificate_pem, _options)
      when certificate_pem in [nil, ""] do
    {:error, "certificate_not_configured"}
  end

  def verify_signature_element(signed_xml, certificate_pem, options)
      when is_binary(signed_xml) and is_binary(certificate_pem) and is_list(options) do
    with {:ok, parsed, sentinel} <- parse_xml_document(signed_xml),
         {:ok, signature_element} <- extract_single_signature(parsed),
         {:ok, signature_info} <- extract_signature_info(signature_element),
         {:ok, target_element} <-
           find_signed_element(
             parsed,
             signature_info.reference_uri,
             signature_element,
             options
           ),
         {:ok, public_key} <- extract_public_key(certificate_pem) do
      canonical_target = canonicalize_target(target_element, signature_element, sentinel)

      with :ok <- verify_digest(canonical_target, signature_info.digest_value),
           :ok <- verify_signature_value(signature_info, public_key, sentinel) do
        {:ok, %{element: target_element, canonical_xml: canonical_target}}
      end
    end
  rescue
    error ->
      {:error, "Failed to verify signature: #{inspect(error)}"}
  catch
    :exit, reason ->
      {:error, "Failed to verify signature: #{inspect(reason)}"}

    :throw, reason ->
      {:error, "Failed to verify signature: #{inspect(reason)}"}
  end

  @doc """
  Verifies an HTTP-Redirect binding signature (SigAlg/Signature query parameters).
  """
  def verify_redirect_signature(signed_data, signature_algorithm, signature_b64, certificate) do
    with true <- is_binary(signed_data),
         :ok <- validate_redirect_algorithm(signature_algorithm),
         {:ok, certificate_pem} <- certificate_pem(certificate),
         {:ok, public_key} <- extract_public_key(certificate_pem),
         {:ok, signature_bytes} <- decode_base64_signature(signature_b64) do
      if :public_key.verify(signed_data, :sha256, signature_bytes, public_key) do
        :ok
      else
        {:error, "signature_invalid"}
      end
    else
      false -> {:error, "invalid_signed_data"}
      :error -> {:error, "invalid_base64_signature"}
      {:error, reason} -> {:error, reason}
    end
  rescue
    error ->
      {:error, "Failed to verify signature: #{inspect(error)}"}
  catch
    :exit, reason ->
      {:error, "Failed to verify signature: #{inspect(reason)}"}

    :throw, reason ->
      {:error, "Failed to verify signature: #{inspect(reason)}"}
  end

  @doc """
  Canonicalizes XML using Exclusive XML Canonicalization (xml-exc-c14n#).

  Namespace declarations are emitted on the element that visibly utilizes
  them, before normal attributes; attributes and namespaces are sorted per
  C14N; whitespace text nodes are preserved; and text/attribute escaping
  follows the C14N rules.
  """
  def canonicalize_xml(xml_string) when is_binary(xml_string) do
    case parse_xml_document(xml_string) do
      {:ok, parsed, sentinel} -> canonicalize_target(parsed, nil, sentinel)
      {:error, reason} -> raise ArgumentError, reason
    end
  end

  # Private helper functions

  defp parse_xml_document(xml) do
    with {:ok, protected_xml, sentinel} <- protect_cr_references(xml) do
      {:ok, SweetXml.parse(protected_xml, document: true), sentinel}
    end
  rescue
    error ->
      {:error, "Failed to parse XML: #{inspect(error)}"}
  catch
    :exit, reason ->
      {:error, "Failed to parse XML: #{inspect(reason)}"}

    :throw, reason ->
      {:error, "Failed to parse XML: #{inspect(reason)}"}
  end

  defp protect_cr_references(xml) do
    with {:ok, sentinel} <- find_cr_sentinel(xml) do
      protected =
        Regex.split(
          ~r/(<!\[CDATA\[.*?\]\]>|<!--.*?-->|<\?.*?\?>)/s,
          xml,
          include_captures: true
        )
        |> Enum.map_join(fn segment ->
          if String.starts_with?(segment, "<![CDATA[") or
               String.starts_with?(segment, "<!--") or
               String.starts_with?(segment, "<?") do
            segment
          else
            Regex.replace(~r/&#(?:[xX]0*[dD]|0*13);/, segment, sentinel)
          end
        end)

      {:ok, protected, sentinel}
    end
  end

  defp find_cr_sentinel(xml) do
    Enum.find_value(0xF0000..0xF00FF, {:error, "could not isolate CR references"}, fn
      codepoint ->
        candidate = <<codepoint::utf8>>
        hex = Integer.to_string(codepoint, 16)
        decimal = Integer.to_string(codepoint)
        numeric_reference = ~r/&#(?:[xX]0*#{hex}|0*#{decimal});/i

        if String.contains?(xml, candidate) or Regex.match?(numeric_reference, xml) do
          nil
        else
          {:ok, candidate}
        end
    end)
  end

  defp certificate_pem(%Certificate{certificate: certificate_pem})
       when is_binary(certificate_pem),
       do: {:ok, certificate_pem}

  defp certificate_pem(certificate_pem) when is_binary(certificate_pem),
    do: {:ok, certificate_pem}

  defp certificate_pem(_), do: {:error, "certificate_not_configured"}

  defp validate_redirect_algorithm(@supported_signature_method), do: :ok
  defp validate_redirect_algorithm(_), do: {:error, "unsupported_signature_algorithm"}

  defp decode_base64_signature(signature_b64) when is_binary(signature_b64) do
    normalized =
      signature_b64
      |> String.trim()
      |> String.replace(~r/\s+/, "")

    case Base.decode64(normalized) do
      {:ok, bytes} -> {:ok, bytes}
      :error -> :error
    end
  end

  defp decode_base64_signature(_), do: :error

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
         {:ok, reference_uri, digest_value} <- extract_reference_info(signed_info),
         :ok <- validate_signed_info_algorithms(signed_info) do
      {:ok,
       %{
         signed_info: signed_info,
         signature_value: signature_value,
         reference_uri: reference_uri,
         digest_value: digest_value
       }}
    end
  end

  defp extract_reference_info(signed_info) do
    with {:ok, reference} <-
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
         :ok <- validate_transforms(reference) do
      {:ok, get_attribute(reference, "URI") || "", digest_value}
    end
  end

  defp validate_signed_info_algorithms(signed_info) do
    with {:ok, canonicalization_method} <-
           find_single_element(
             signed_info,
             "CanonicalizationMethod",
             "canonicalization_method_not_found",
             "multiple_canonicalization_methods"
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
         :ok <- validate_algorithm(canonicalization_method, @exclusive_c14n_method),
         :ok <- validate_algorithm(signature_method, @supported_signature_method) do
      validate_algorithm(digest_method, @supported_digest_method)
    end
  end

  defp validate_transforms(reference) do
    transform_elements = find_elements(reference, "Transform")
    algorithms = Enum.map(transform_elements, &get_attribute(&1, "Algorithm"))

    cond do
      algorithms == [@enveloped_signature_transform, @exclusive_c14n_method] ->
        :ok

      @enveloped_signature_transform not in algorithms ->
        {:error, "missing_enveloped_signature_transform"}

      @exclusive_c14n_method not in algorithms ->
        {:error, "missing_canonicalization_transform"}

      true ->
        {:error, "unsupported_transform_algorithm"}
    end
  end

  defp validate_algorithm(element, expected_algorithm) do
    if get_attribute(element, "Algorithm") == expected_algorithm do
      :ok
    else
      {:error, "unsupported_signature_algorithm"}
    end
  end

  defp find_signed_element(parsed, reference_uri, signature_element, options) do
    require_root = Keyword.get(options, :require_root, false)

    result =
      cond do
        reference_uri in [nil, ""] ->
          {:ok, parsed}

        String.starts_with?(reference_uri, "#") and String.length(reference_uri) > 1 ->
          id = String.replace_prefix(reference_uri, "#", "")

          case find_elements_by_id(parsed, id) do
            [] ->
              {:error, "signature_target_not_found"}

            [target] ->
              if require_root and target != root_element(parsed) do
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

    with {:ok, target} <- result do
      if target == signature_element do
        {:error, "invalid_signature_target"}
      else
        {:ok, target}
      end
    end
  end

  defp resolve_signing_target(parsed, reference_uri) do
    cond do
      reference_uri in [nil, ""] ->
        {:ok, parsed}

      String.starts_with?(reference_uri, "#") and String.length(reference_uri) > 1 ->
        id = String.replace_prefix(reference_uri, "#", "")

        case find_elements_by_id(parsed, id) do
          [target] -> {:ok, target}
          [] -> {:error, "signature_target_not_found"}
          _ -> {:error, "multiple_signature_targets"}
        end

      true ->
        {:error, "unsupported_signature_reference"}
    end
  end

  defp root_element({:xmlDocument, content}) do
    Enum.find(content, &match?({:xmlElement, _, _, _, _, _, _, _, _, _, _, _}, &1))
  end

  defp root_element(element), do: element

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

  defp verify_signature_value(signature_info, public_key, sentinel) do
    case decode_base64_signature(signature_info.signature_value) do
      {:ok, signature_bytes} ->
        canonical_signed_info =
          canonicalize_element(signature_info.signed_info, %{}, nil, sentinel)

        if :public_key.verify(canonical_signed_info, :sha256, signature_bytes, public_key) do
          :ok
        else
          {:error, "signature_invalid"}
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

      if String.trim(text) == "", do: {:error, missing_error}, else: {:ok, String.trim(text)}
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

  defp find_elements({:xmlDocument, content}, target_name) do
    find_elements(content, target_name)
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

  defp find_elements_by_id({:xmlDocument, content}, id) do
    find_elements_by_id(content, id)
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

  defp canonicalize_target(target, excluded_element, sentinel) do
    canonicalize_element(target, %{}, excluded_element, sentinel)
  end

  defp canonicalize_element(
         {:xmlDocument, content},
         _rendered_namespaces,
         excluded_element,
         sentinel
       ) do
    nodes =
      Enum.filter(content, fn node ->
        match?({:xmlElement, _, _, _, _, _, _, _, _, _, _, _}, node) or
          match?({:xmlPI, _, _, _, _}, node)
      end)

    root_index =
      Enum.find_index(nodes, &match?({:xmlElement, _, _, _, _, _, _, _, _, _, _, _}, &1))

    if is_nil(root_index) do
      ""
    else
      {before_nodes, [root | after_nodes]} = Enum.split(nodes, root_index)

      before_xml =
        Enum.map_join(before_nodes, "", fn pi ->
          canonicalize_element(pi, %{}, excluded_element, sentinel) <> "\n"
        end)

      root_xml = canonicalize_element(root, %{}, excluded_element, sentinel)

      after_xml =
        Enum.map_join(after_nodes, "", fn pi ->
          "\n" <> canonicalize_element(pi, %{}, excluded_element, sentinel)
        end)

      before_xml <> root_xml <> after_xml
    end
  end

  defp canonicalize_element(
         {:xmlElement, name, _expanded, _nsinfo, namespace, _parents, _pos, attributes, children,
          _language, _xmlbase, _elementdef} = element,
         rendered_namespaces,
         excluded_element,
         sentinel
       ) do
    if excluded_element != nil and element == excluded_element do
      ""
    else
      tag_name = to_name_string(name)
      in_scope = namespace_map(namespace)
      normal_attributes = normal_attributes(attributes)

      {namespace_declarations, rendered_after} =
        render_namespace_declarations(tag_name, normal_attributes, in_scope, rendered_namespaces)

      sorted_attributes = sort_attributes(normal_attributes, in_scope)

      attr_string =
        format_attributes(namespace_declarations ++ sorted_attributes, sentinel)

      children_xml =
        Enum.map_join(children, "", fn child ->
          canonicalize_element(child, rendered_after, excluded_element, sentinel)
        end)

      "<#{tag_name}#{attr_string}>#{children_xml}</#{tag_name}>"
    end
  end

  defp canonicalize_element(
         {:xmlText, _parents, _pos, _language, value, _type},
         _rendered_namespaces,
         _excluded_element,
         sentinel
       ) do
    value
    |> value_to_string()
    |> escape_text_value(sentinel)
  end

  defp canonicalize_element(
         {:xmlPI, target, _parents, _pos, data},
         _rendered_namespaces,
         _excluded_element,
         _sentinel
       ) do
    data_string = value_to_string(data)

    if data_string == "" do
      "<?#{to_name_string(target)}?>"
    else
      "<?#{to_name_string(target)} #{data_string}?>"
    end
  end

  defp canonicalize_element(_other, _rendered_namespaces, _excluded_element, _sentinel), do: ""

  defp namespace_map({:xmlNamespace, default, nodes}) do
    map =
      nodes
      |> List.wrap()
      |> Map.new(fn {prefix, uri} -> {to_name_string(prefix), to_name_string(uri)} end)

    case to_name_string(default) do
      "" -> map
      default_uri -> Map.put(map, "", default_uri)
    end
  end

  defp namespace_map(_), do: %{}

  defp normal_attributes(attributes) do
    attributes
    |> Enum.flat_map(fn
      {:xmlAttribute, name, _expanded, _nsinfo, _ns, _parents, _pos, _language, value, _norm} ->
        attr_name = to_name_string(name)

        if attr_name == "xmlns" or String.starts_with?(attr_name, "xmlns:") do
          []
        else
          [{attr_name, value_to_string(value)}]
        end

      _ ->
        []
    end)
  end

  defp render_namespace_declarations(tag_name, normal_attributes, in_scope, rendered_namespaces) do
    visible_prefixes =
      visible_prefixes(tag_name, normal_attributes)

    {declarations, rendered_after} =
      Enum.reduce(visible_prefixes, {[], rendered_namespaces}, fn prefix,
                                                                  {declarations, rendered} ->
        render_namespace_prefix(prefix, in_scope, declarations, rendered)
      end)

    sorted_declarations =
      Enum.sort_by(declarations, fn {name, _value} ->
        if name == "xmlns", do: "", else: String.replace_prefix(name, "xmlns:", "")
      end)

    {sorted_declarations, rendered_after}
  end

  defp visible_prefixes(tag_name, normal_attributes) do
    element_prefix = element_prefix(tag_name)

    element_visible =
      case element_prefix do
        "" -> [""]
        prefix -> [prefix]
      end

    attribute_visible =
      normal_attributes
      |> Enum.map(fn {name, _value} -> attribute_prefix(name) end)
      |> Enum.reject(&(&1 in [nil, "xml", "xmlns"]))

    Enum.uniq(element_visible ++ attribute_visible)
  end

  defp render_namespace_prefix("", in_scope, declarations, rendered) do
    desired = Map.get(in_scope, "", "")
    previous = Map.get(rendered, "")

    cond do
      desired != "" and previous != desired ->
        {declarations ++ [{"xmlns", desired}], Map.put(rendered, "", desired)}

      desired == "" and Map.has_key?(rendered, "") and previous != "" ->
        {declarations ++ [{"xmlns", ""}], Map.put(rendered, "", "")}

      true ->
        {declarations, rendered}
    end
  end

  defp render_namespace_prefix(prefix, in_scope, declarations, rendered) do
    case Map.get(in_scope, prefix) do
      nil ->
        {declarations, rendered}

      desired ->
        if Map.get(rendered, prefix) == desired do
          {declarations, rendered}
        else
          {declarations ++ [{"xmlns:" <> prefix, desired}], Map.put(rendered, prefix, desired)}
        end
    end
  end

  defp sort_attributes(attributes, in_scope) do
    attributes
    |> Enum.map(fn {name, value} ->
      prefix = attribute_prefix(name)
      local = local_name(name)
      namespace_uri = attribute_namespace_uri(prefix, in_scope)
      {{namespace_uri, local, name}, {name, value}}
    end)
    |> Enum.sort_by(fn {key, _attr} -> key end)
    |> Enum.map(fn {_key, attr} -> attr end)
  end

  defp attribute_namespace_uri(nil, _in_scope), do: ""
  defp attribute_namespace_uri("xml", _in_scope), do: "http://www.w3.org/XML/1998/namespace"
  defp attribute_namespace_uri(prefix, in_scope), do: Map.get(in_scope, prefix, "")

  defp format_attributes([], _sentinel), do: ""

  defp format_attributes(attributes, sentinel) do
    attr_strings =
      Enum.map(attributes, fn {name, value} ->
        "#{name}=\"#{escape_attribute_value(value, sentinel)}\""
      end)

    " " <> Enum.join(attr_strings, " ")
  end

  defp escape_attribute_value(value, sentinel) do
    value
    |> String.replace("&", "&amp;")
    |> String.replace("<", "&lt;")
    |> String.replace("\"", "&quot;")
    |> String.replace("\t", "&#x9;")
    |> String.replace("\n", "&#xA;")
    |> String.replace("\r", "&#xD;")
    |> restore_cr_sentinel(sentinel)
  end

  defp escape_text_value(value, sentinel) do
    value
    |> String.replace("&", "&amp;")
    |> String.replace("<", "&lt;")
    |> String.replace(">", "&gt;")
    |> String.replace("\r", "&#xD;")
    |> restore_cr_sentinel(sentinel)
  end

  defp restore_cr_sentinel(value, sentinel) when is_binary(sentinel) and sentinel != "" do
    if String.contains?(value, sentinel),
      do: String.replace(value, sentinel, "&#xD;"),
      else: value
  end

  defp restore_cr_sentinel(value, _sentinel), do: value

  defp to_name_string(nil), do: ""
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
    with {:ok, signature_value} <- sign_data(canonical_signed_info, certificate) do
      signature_value_base64 = Base.encode64(signature_value)

      # Get certificate data for KeyInfo
      cert_data = Certificate.certificate_data(certificate)

      # Build complete signature element
      signature_element =
        """
        <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="#{escape_attribute_value(signature_id, "")}">
          #{signed_info}
          <ds:SignatureValue>#{escape_text_value(signature_value_base64, "")}</ds:SignatureValue>
          <ds:KeyInfo>
            <ds:X509Data>
              <ds:X509Certificate>#{escape_text_value(cert_data, "")}</ds:X509Certificate>
            </ds:X509Data>
          </ds:KeyInfo>
        </ds:Signature>
        """
        |> String.trim()

      {:ok, signature_element}
    end
  end

  defp create_signed_info(digest_base64, options) do
    reference_uri = Keyword.get(options, :reference_uri, "")

    """
    <ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <ds:CanonicalizationMethod Algorithm="#{@exclusive_c14n_method}"/>
      <ds:SignatureMethod Algorithm="#{@supported_signature_method}"/>
      <ds:Reference URI="#{escape_attribute_value(reference_uri, "")}">
        <ds:Transforms>
          <ds:Transform Algorithm="#{@enveloped_signature_transform}"/>
          <ds:Transform Algorithm="#{@exclusive_c14n_method}"/>
        </ds:Transforms>
        <ds:DigestMethod Algorithm="#{@supported_digest_method}"/>
        <ds:DigestValue>#{escape_text_value(digest_base64, "")}</ds:DigestValue>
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
        {:ok, :public_key.sign(data, :sha256, private_key)}

      {:error, reason} ->
        {:error, reason}
    end
  rescue
    error ->
      {:error, "signing_failed_#{inspect(error)}"}
  catch
    :exit, reason ->
      {:error, "signing_failed_#{inspect(reason)}"}

    :throw, reason ->
      {:error, "signing_failed_#{inspect(reason)}"}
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
        # Insert directly after the first Issuer element without adding text
        # nodes, so removing the signature restores the original document.
        String.replace(
          xml_string,
          ~r/(<(?:\w+:)?Issuer[^>]*>.*?<\/(?:\w+:)?Issuer>)/s,
          "\\1#{signature_element}",
          global: false
        )

      :before_close ->
        # Insert before the closing tag of the root element
        String.replace(xml_string, ~r/(<\/[^>]+>\s*)$/, "#{signature_element}\\1", global: false)

      {:after_element, element_name} ->
        # Insert after a specific element
        escaped_name = Regex.escape(to_string(element_name))
        pattern = ~r/(<#{escaped_name}[^>]*>.*?<\/#{escaped_name}>)/s
        String.replace(xml_string, pattern, "\\1#{signature_element}", global: false)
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
