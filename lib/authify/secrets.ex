defmodule Authify.Secrets do
  @moduledoc """
  Resolves secret configuration values from environment variables.

  These functions are called from `config/runtime.exs` while the release
  boots, before applications start. They must therefore stay dependency
  free: no application configuration, no other project modules, no side
  effects beyond reading the environment.
  """

  # Literals that are public knowledge: the old compile-time fallback, the
  # dev-only fallbacks, and the example values shipped (commented out) in
  # this repository's manifests. Compared case-insensitively and after
  # trimming; production must never accept them as secrets. Keep in sync
  # with the @dev_* attributes below.
  @public_literals [
    "YOUR-SECRET-KEY-HERE-PLEASE-CHANGE-IN-PRODUCTION",
    "AUTHIFY-LOCAL-DEV-ONLY-GUARDIAN-KEY-NOT-FOR-PRODUCTION",
    "DEV_ENCRYPTION_PASSWORD_CHANGE_IN_PRODUCTION",
    "USE_MIX_PHX_GEN_SECRET_TO_GENERATE_A_SECURE_KEY"
  ]

  # Fixed, clearly non-production keys for :dev and :test only.
  @dev_guardian_secret "authify-local-dev-only-guardian-key-not-for-production"
  @dev_encryption_password "dev_encryption_password_change_in_production"

  @doc """
  Resolves the secret used by `Authify.Guardian` to sign and verify JWTs.

  `GUARDIAN_SECRET_KEY` takes precedence; `SECRET_KEY_BASE` is the fallback
  for deployments that only configure the Phoenix secret. Blank or
  whitespace-only values are treated as unset so they cannot silently
  become the signing key.

  In `:prod` (and any other non-local environment) this raises when neither
  variable is set or when the resolved value is a well-known placeholder:
  a default JWT secret is public knowledge and would let anyone forge valid
  tokens, so production refuses to boot instead of falling back.

  In `:dev` and `:test` a fixed, clearly non-production key is returned so
  local boot and the test suite stay simple. Both environments can still
  override it via the environment variables above.
  """
  @spec guardian_secret_key(atom()) :: String.t()
  def guardian_secret_key(env) when env in [:dev, :test] do
    fetch_env("GUARDIAN_SECRET_KEY") || fetch_env("SECRET_KEY_BASE") || @dev_guardian_secret
  end

  def guardian_secret_key(env) do
    resolve_secret!(
      "GUARDIAN_SECRET_KEY",
      "SECRET_KEY_BASE",
      env,
      "Guardian JWT secret"
    )
  end

  @doc """
  Resolves the password used to encrypt sensitive database fields (private
  keys, tokens, etc.).

  `ENCRYPTION_PASSWORD` takes precedence; `SECRET_KEY_BASE` is the fallback.
  Blank or whitespace-only values are treated as unset.

  In `:prod` (and any other non-local environment) this raises when neither
  variable is set or when the resolved value is a well-known placeholder:
  a blank or public encryption password would leave stored fields
  effectively unencrypted, so production refuses to boot.

  In `:dev` and `:test` a fixed, clearly non-production key is returned so
  local boot and the test suite stay simple.
  """
  @spec encryption_password(atom()) :: String.t()
  def encryption_password(env) when env in [:dev, :test] do
    fetch_env("ENCRYPTION_PASSWORD") || fetch_env("SECRET_KEY_BASE") ||
      @dev_encryption_password
  end

  def encryption_password(env) do
    resolve_secret!(
      "ENCRYPTION_PASSWORD",
      "SECRET_KEY_BASE",
      env,
      "encryption password"
    )
  end

  @doc """
  Raises when `value` is a well-known placeholder secret.

  Used in production for secrets that are not resolved through
  `guardian_secret_key/1` or `encryption_password/1` (notably
  `SECRET_KEY_BASE` itself), so a deployment cannot boot with a publicly
  known value: a placeholder Phoenix secret would let anyone forge session
  cookies. `nil` is accepted; the caller decides how to treat a missing
  value.
  """
  @spec reject_public_placeholder!(String.t() | nil, String.t()) :: :ok
  def reject_public_placeholder!(nil, _name), do: :ok

  def reject_public_placeholder!(value, name) do
    if public_placeholder?(value) do
      raise_placeholder!(name, nil)
    end

    :ok
  end

  # Reads an environment variable, treating blank or whitespace-only values
  # as unset. Non-blank values are returned exactly as set, so every consumer
  # of the same variable (e.g. the endpoint's secret_key_base in
  # config/runtime.exs) resolves the same value.
  defp fetch_env(name) do
    case System.get_env(name) do
      nil ->
        nil

      value ->
        if String.trim(value) == "" do
          nil
        else
          value
        end
    end
  end

  # Resolves primary-or-fallback for a non-local environment, raising when
  # nothing real is configured.
  defp resolve_secret!(primary, fallback, env, description) do
    case fetch_env(primary) || fetch_env(fallback) do
      nil ->
        raise """
        cannot start: no #{description} is configured for environment #{inspect(env)}.

        Set #{primary} (recommended) or #{fallback} in the environment. \
        Generate a secret with:

            mix phx.gen.secret

        Refusing to boot without one: a default #{description} is public
        knowledge and would compromise everything it protects.
        """

      secret ->
        if public_placeholder?(secret) do
          raise_placeholder!(description, env)
        else
          secret
        end
    end
  end

  defp raise_placeholder!(description, env) do
    environment = if env, do: " configured for environment #{inspect(env)}", else: ""

    raise """
    cannot start: the #{description}#{environment} is a well-known \
    placeholder value.

    Placeholder secrets are public knowledge and would allow forged
    sessions/tokens to be accepted. Replace the secret with a real one
    generated by:

        mix phx.gen.secret
    """
  end

  defp public_placeholder?(secret) do
    normalized = secret |> String.trim() |> String.upcase()

    String.contains?(normalized, "CHANGE_ME") or normalized in @public_literals
  end
end
