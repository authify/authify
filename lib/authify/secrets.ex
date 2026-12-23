defmodule Authify.Secrets do
  @moduledoc """
  Resolves secret configuration values from environment variables.

  These functions are called from `config/runtime.exs` while the release
  boots, before applications start. They must therefore stay dependency
  free: no application configuration, no other project modules, no side
  effects beyond reading the environment.
  """

  @doc """
  Resolves the secret used by `Authify.Guardian` to sign and verify JWTs.

  `GUARDIAN_SECRET_KEY` takes precedence; `SECRET_KEY_BASE` is the fallback
  for deployments that only configure the Phoenix secret.

  In `:prod` this raises when neither variable is set. A default or
  hardcoded JWT secret would be public knowledge and would let anyone
  forge valid tokens, so production refuses to boot instead of falling
  back to a literal.

  In `:dev` and `:test` a fixed, clearly non-production key is returned so
  local boot and the test suite stay simple. Both environments can still
  override it via the environment variables above.
  """
  @spec guardian_secret_key(atom()) :: String.t()
  def guardian_secret_key(env) when env in [:dev, :test] do
    System.get_env("GUARDIAN_SECRET_KEY") ||
      System.get_env("SECRET_KEY_BASE") ||
      "authify-local-dev-only-guardian-key-not-for-production"
  end

  def guardian_secret_key(:prod) do
    case System.get_env("GUARDIAN_SECRET_KEY") || System.get_env("SECRET_KEY_BASE") do
      nil ->
        raise """
        cannot start: no Guardian JWT secret is configured.

        Set GUARDIAN_SECRET_KEY (recommended: a secret dedicated to JWT
        signing) or SECRET_KEY_BASE in the environment. Generate a secret
        with:

            mix phx.gen.secret

        Refusing to boot without one: a default JWT secret is public
        knowledge and would allow forged tokens to be accepted.
        """

      secret ->
        secret
    end
  end
end
