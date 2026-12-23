defmodule Authify.SecretsTest do
  # Mutates process-global environment variables, so this cannot run async
  # alongside other cases.
  use Authify.DataCase, async: false

  import Authify.AccountsFixtures

  alias Authify.Secrets

  @public_placeholder "your-secret-key-here-please-change-in-production"

  # Snapshot of the compile-time Guardian configuration, read from
  # config/config.exs in isolation (runtime.exs is not evaluated here).
  # Application.compile_env/2 cannot be used: by the time test files are
  # compiled, runtime.exs has already been evaluated and its values are
  # indistinguishable from compile-time ones.
  @compile_time_config Config.Reader.read!(
                         Path.expand("../../config/config.exs", __DIR__),
                         env: :prod
                       )
  @compile_time_guardian_config @compile_time_config[:authify][Authify.Guardian]

  setup do
    guardian = System.get_env("GUARDIAN_SECRET_KEY")
    secret_key_base = System.get_env("SECRET_KEY_BASE")

    on_exit(fn ->
      restore_env("GUARDIAN_SECRET_KEY", guardian)
      restore_env("SECRET_KEY_BASE", secret_key_base)
    end)

    :ok
  end

  defp restore_env(key, nil), do: System.delete_env(key)
  defp restore_env(key, value), do: System.put_env(key, value)

  describe "guardian_secret_key/1 in production" do
    test "uses GUARDIAN_SECRET_KEY when set" do
      System.put_env("GUARDIAN_SECRET_KEY", "guardian-specific-secret")
      System.put_env("SECRET_KEY_BASE", "phoenix-secret")

      assert Secrets.guardian_secret_key(:prod) == "guardian-specific-secret"
    end

    test "falls back to SECRET_KEY_BASE when GUARDIAN_SECRET_KEY is unset" do
      System.delete_env("GUARDIAN_SECRET_KEY")
      System.put_env("SECRET_KEY_BASE", "phoenix-secret")

      assert Secrets.guardian_secret_key(:prod) == "phoenix-secret"
    end

    test "refuses to boot when neither secret is set" do
      System.delete_env("GUARDIAN_SECRET_KEY")
      System.delete_env("SECRET_KEY_BASE")

      assert_raise RuntimeError, ~r/GUARDIAN_SECRET_KEY.*SECRET_KEY_BASE/s, fn ->
        Secrets.guardian_secret_key(:prod)
      end
    end

    test "treats blank and whitespace-only values as unset" do
      System.put_env("GUARDIAN_SECRET_KEY", "")
      System.put_env("SECRET_KEY_BASE", "   ")

      assert_raise RuntimeError, ~r/GUARDIAN_SECRET_KEY.*SECRET_KEY_BASE/s, fn ->
        Secrets.guardian_secret_key(:prod)
      end
    end

    test "skips a blank GUARDIAN_SECRET_KEY and uses SECRET_KEY_BASE" do
      System.put_env("GUARDIAN_SECRET_KEY", "  ")
      System.put_env("SECRET_KEY_BASE", "phoenix-secret")

      assert Secrets.guardian_secret_key(:prod) == "phoenix-secret"
    end

    test "uses a padded non-blank value exactly as set" do
      # Other consumers of SECRET_KEY_BASE (the endpoint, the encryption
      # password) read the raw value; Guardian must resolve the same one.
      System.put_env("GUARDIAN_SECRET_KEY", " padded-secret ")

      assert Secrets.guardian_secret_key(:prod) == " padded-secret "
    end

    test "rejects well-known placeholder values" do
      for placeholder <- [
            @public_placeholder,
            "CHANGE_ME_use_mix_phx_gen_secret",
            "CHANGE_ME_IN_PRODUCTION_use_mix_phx_gen_secret_to_generate_a_secure_key",
            # The example value shipped (commented out) in docker-compose.yml
            # and k8s/secret.yaml for the optional GUARDIAN_SECRET_KEY entry.
            "use_mix_phx_gen_secret_to_generate_a_secure_key",
            # Case variations must be caught too.
            "change_me_use_mix_phx_gen_secret"
          ] do
        System.put_env("GUARDIAN_SECRET_KEY", placeholder)
        System.delete_env("SECRET_KEY_BASE")

        assert_raise RuntimeError, ~r/placeholder/i, fn ->
          Secrets.guardian_secret_key(:prod)
        end

        System.delete_env("GUARDIAN_SECRET_KEY")
        System.put_env("SECRET_KEY_BASE", placeholder)

        assert_raise RuntimeError, ~r/placeholder/i, fn ->
          Secrets.guardian_secret_key(:prod)
        end
      end
    end
  end

  describe "guardian_secret_key/1 in dev/test" do
    test "uses GUARDIAN_SECRET_KEY when set" do
      System.put_env("GUARDIAN_SECRET_KEY", "guardian-specific-secret")
      System.delete_env("SECRET_KEY_BASE")

      for env <- [:dev, :test] do
        assert Secrets.guardian_secret_key(env) == "guardian-specific-secret"
      end
    end

    test "falls back to SECRET_KEY_BASE when GUARDIAN_SECRET_KEY is unset" do
      System.delete_env("GUARDIAN_SECRET_KEY")
      System.put_env("SECRET_KEY_BASE", "phoenix-secret")

      assert Secrets.guardian_secret_key(:test) == "phoenix-secret"
    end

    test "treats blank values as unset and falls through" do
      System.put_env("GUARDIAN_SECRET_KEY", "")
      System.put_env("SECRET_KEY_BASE", "phoenix-secret")

      assert Secrets.guardian_secret_key(:test) == "phoenix-secret"

      System.put_env("GUARDIAN_SECRET_KEY", "   ")
      System.put_env("SECRET_KEY_BASE", "")

      key = Secrets.guardian_secret_key(:test)

      assert is_binary(key)
      assert key != ""
      refute key == @public_placeholder
    end

    test "boots with a local-only key when nothing is set" do
      System.delete_env("GUARDIAN_SECRET_KEY")
      System.delete_env("SECRET_KEY_BASE")

      key = Secrets.guardian_secret_key(:test)

      assert is_binary(key)
      assert key != ""
      refute key == @public_placeholder
    end
  end

  describe "guardian_secret_key/1 in other environments" do
    test "fails closed like production instead of raising FunctionClauseError" do
      System.delete_env("GUARDIAN_SECRET_KEY")
      System.delete_env("SECRET_KEY_BASE")

      assert_raise RuntimeError, ~r/GUARDIAN_SECRET_KEY.*SECRET_KEY_BASE/s, fn ->
        Secrets.guardian_secret_key(:staging)
      end
    end
  end

  describe "compile-time configuration" do
    test "does not configure a secret_key at compile time" do
      refute Keyword.has_key?(@compile_time_guardian_config, :secret_key)
      assert Keyword.get(@compile_time_guardian_config, :issuer) == "authify"
    end

    test "config.exs no longer contains the public placeholder fallback" do
      source = File.read!(Path.expand("../../config/config.exs", __DIR__))

      refute source =~ @public_placeholder
    end
  end

  describe "runtime configuration wiring" do
    test "Guardian is configured with the secret resolved at boot" do
      secret_key = Application.get_env(:authify, Authify.Guardian, [])[:secret_key]

      assert is_binary(secret_key)
      assert secret_key != ""
      refute secret_key == @public_placeholder

      # Guardian reads its configuration at call time; it must see exactly
      # the value runtime.exs resolved, not some other hardcoded literal.
      assert Authify.Guardian.config(:secret_key) == secret_key
    end

    test "Guardian actually signs tokens with the runtime-configured secret" do
      user = user_fixture()

      assert {:ok, token, _claims} = Authify.Guardian.encode_and_sign(user)

      secret = Authify.Guardian.config(:secret_key)

      # Independently re-verify the token signature with the resolved
      # secret: this only passes if Guardian signed with that exact key.
      assert {true, _jwt, _jws} = JOSE.JWT.verify(JOSE.JWK.from_oct(secret), token)

      # A token verified against any other key must fail.
      refute elem(JOSE.JWT.verify(JOSE.JWK.from_oct("some-other-secret"), token), 0)
    end
  end
end
