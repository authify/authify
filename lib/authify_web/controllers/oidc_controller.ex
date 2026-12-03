defmodule AuthifyWeb.OIDCController do
  use AuthifyWeb, :controller

  alias Authify.Certificates

  # OIDC discovery is part of the OAuth2/OIDC identity provider surface.
  plug AuthifyWeb.Plugs.FeatureToggle,
    feature: :allow_oauth,
    message: "OAuth2/OIDC is not enabled for this organization"

  @doc """
  OIDC Discovery endpoint.
  Returns the OpenID Connect configuration for this provider.
  """
  def discovery(conn, _params) do
    organization = conn.assigns[:current_organization]
    base_url = AuthifyWeb.Endpoint.url()
    org_base_url = "#{base_url}/#{organization.slug}"

    config = %{
      issuer: org_base_url,
      authorization_endpoint: "#{org_base_url}/oauth/authorize",
      token_endpoint: "#{org_base_url}/oauth/token",
      userinfo_endpoint: "#{org_base_url}/oauth/userinfo",
      jwks_uri: "#{org_base_url}/.well-known/jwks",
      response_types_supported: ["code"],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["RS256"],
      scopes_supported: scopes_supported(organization),
      claims_supported: claims_supported(organization),
      grant_types_supported: ["authorization_code"],
      response_modes_supported: ["query"],
      token_endpoint_auth_methods_supported: ["client_secret_post", "client_secret_basic"],
      code_challenge_methods_supported: ["S256", "plain"]
    }

    json(conn, config)
  end

  # Built-in OAuth scopes plus any org-defined custom scopes. Custom scopes
  # are requestable end to end (application registration, request validation,
  # consent screen) so clients can request them and receive the gated claims.
  defp scopes_supported(organization) do
    base_scopes = ["openid", "profile", "email", "phone"]

    custom_scopes =
      case organization do
        nil -> []
        %{id: id} -> Authify.Accounts.list_custom_scope_names(id)
      end

    base_scopes ++ custom_scopes
  end

  # Standard claims plus any org-defined custom attributes that emit claims.
  # Custom attribute names are advertised so clients know which claims are
  # available for the organization.
  defp claims_supported(organization) do
    base_claims = [
      "sub",
      "name",
      "given_name",
      "family_name",
      "preferred_username",
      "picture",
      "locale",
      "zoneinfo",
      "website",
      "team",
      "title",
      "email",
      "email_verified",
      "phone_number",
      "phone_number_verified",
      "updated_at",
      "nonce"
    ]

    custom_claims =
      case organization do
        nil ->
          []

        %{id: id} ->
          Authify.Accounts.list_claim_attributes(id)
          |> Enum.map(& &1.name)
      end

    base_claims ++ custom_claims
  end

  @doc """
  JWKS endpoint for public keys.
  Returns the active signing certificate's public key in JWK format.
  """
  def jwks(conn, _params) do
    organization = conn.assigns[:current_organization]

    case Certificates.get_active_oauth_signing_certificate(organization) do
      nil ->
        # No active certificate, return empty keyset
        json(conn, %{keys: []})

      certificate ->
        jwk = convert_certificate_to_jwk(certificate)
        json(conn, %{keys: [jwk]})
    end
  end

  # Convert an RSA certificate to JWK format
  defp convert_certificate_to_jwk(certificate) do
    # Parse the PEM-encoded certificate
    [{:Certificate, der_cert, _}] = :public_key.pem_decode(certificate.certificate)
    otp_cert = :public_key.pkix_decode_cert(der_cert, :otp)

    # Extract the public key from OTP certificate tuple structure
    # OTPCertificate is {:OTPCertificate, tbs_certificate, signature_algorithm, signature}
    tbs_certificate = elem(otp_cert, 1)

    # OTPTBSCertificate structure - field 8 is subjectPublicKeyInfo (0-indexed, so position 7)
    subject_public_key_info = elem(tbs_certificate, 7)

    # OTPSubjectPublicKeyInfo is {:OTPSubjectPublicKeyInfo, algorithm, public_key}
    public_key = elem(subject_public_key_info, 2)

    # RSA public key is a tuple {:RSAPublicKey, modulus, exponent}
    {modulus, exponent} = {elem(public_key, 1), elem(public_key, 2)}

    # Convert to JWK format
    %{
      kty: "RSA",
      use: "sig",
      kid: to_string(certificate.id),
      n: Base.url_encode64(int_to_binary(modulus), padding: false),
      e: Base.url_encode64(int_to_binary(exponent), padding: false),
      alg: "RS256"
    }
  end

  # Convert an integer to binary representation
  defp int_to_binary(int) when is_integer(int) do
    # Convert integer to binary, handling proper encoding
    int
    |> Integer.to_string(16)
    |> String.upcase()
    |> then(fn hex ->
      # Ensure even number of characters
      if rem(String.length(hex), 2) == 1, do: "0" <> hex, else: hex
    end)
    |> Base.decode16!()
  end
end
