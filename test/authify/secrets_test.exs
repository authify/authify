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
    database_url = System.get_env("DATABASE_URL")
    encryption_password = System.get_env("ENCRYPTION_PASSWORD")

    on_exit(fn ->
      restore_env("GUARDIAN_SECRET_KEY", guardian)
      restore_env("SECRET_KEY_BASE", secret_key_base)
      restore_env("DATABASE_URL", database_url)
      restore_env("ENCRYPTION_PASSWORD", encryption_password)
    end)

    :ok
  end

  defp restore_env(key, nil), do: System.delete_env(key)
  defp restore_env(key, value), do: System.put_env(key, value)

  # Evaluates config/runtime.exs the way a production release boot does.
  defp read_prod_runtime_config do
    Config.Reader.read!(Path.expand("../../config/runtime.exs", __DIR__), env: :prod)
  end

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
            # Case and padding variations must be caught too, including the
            # dev-only fallback key.
            "change_me_use_mix_phx_gen_secret",
            "USE_MIX_PHX_GEN_SECRET_TO_GENERATE_A_SECURE_KEY",
            "YOUR-SECRET-KEY-HERE-PLEASE-CHANGE-IN-PRODUCTION",
            "AUTHIFY-LOCAL-DEV-ONLY-GUARDIAN-KEY-NOT-FOR-PRODUCTION",
            "dev_encryption_password_change_in_production",
            " use_mix_phx_gen_secret_to_generate_a_secure_key "
          ] do
        System.put_env("GUARDIAN_SECRET_KEY", placeholder)
        System.delete_env("SECRET_KEY_BASE")

        assert_raise RuntimeError, ~r/placeholder/i, fn ->
          Secrets.guardian_secret_key(:prod)
        end

        System.delete_env("GUARDIAN_SECRET_KEY")
        System.put_env("SECRET_KEY_BASE", placeholder)

        assert_raise RuntimeError,
                     ~r/GUARDIAN_SECRET_KEY.*SECRET_KEY_BASE.*placeholder/s,
                     fn ->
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

  describe "reject_public_placeholder!/2" do
    test "accepts real secrets and nil" do
      assert Secrets.reject_public_placeholder!("a-real-generated-secret", "SECRET_KEY_BASE") ==
               :ok

      assert Secrets.reject_public_placeholder!(nil, "SECRET_KEY_BASE") == :ok
    end

    test "raises for well-known placeholders, naming the secret" do
      for placeholder <- [
            "CHANGE_ME_use_mix_phx_gen_secret",
            "change_me_in_production",
            @public_placeholder,
            "USE_MIX_PHX_GEN_SECRET_TO_GENERATE_A_SECURE_KEY"
          ] do
        assert_raise RuntimeError, ~r/SECRET_KEY_BASE.*placeholder/s, fn ->
          Secrets.reject_public_placeholder!(placeholder, "SECRET_KEY_BASE")
        end
      end
    end
  end

  describe "production runtime configuration (config/runtime.exs)" do
    setup do
      # The prod block requires DATABASE_URL before it reaches the secret
      # checks; a dummy value keeps the tests focused on secrets.
      System.put_env("DATABASE_URL", "ecto://user:pass@localhost/authify")
      :ok
    end

    test "resolves the Guardian secret from GUARDIAN_SECRET_KEY" do
      System.put_env("GUARDIAN_SECRET_KEY", "real-guardian-secret")
      System.put_env("SECRET_KEY_BASE", "real-phoenix-secret")

      config = read_prod_runtime_config()

      assert config[:authify][Authify.Guardian][:secret_key] == "real-guardian-secret"
      assert config[:authify][AuthifyWeb.Endpoint][:secret_key_base] == "real-phoenix-secret"
    end

    test "falls back to SECRET_KEY_BASE for the Guardian secret" do
      System.delete_env("GUARDIAN_SECRET_KEY")
      System.put_env("SECRET_KEY_BASE", "real-phoenix-secret")

      config = read_prod_runtime_config()

      assert config[:authify][Authify.Guardian][:secret_key] == "real-phoenix-secret"
    end

    test "refuses to boot when no Guardian secret is available" do
      # A real ENCRYPTION_PASSWORD keeps the encryption resolver (which runs
      # earlier in runtime.exs) out of the way so this test isolates the
      # Guardian guard.
      System.put_env("ENCRYPTION_PASSWORD", "real-encryption-password")
      System.delete_env("GUARDIAN_SECRET_KEY")
      System.delete_env("SECRET_KEY_BASE")

      assert_raise RuntimeError, ~r/GUARDIAN_SECRET_KEY.*SECRET_KEY_BASE/s, fn ->
        read_prod_runtime_config()
      end
    end

    test "refuses to boot on a placeholder SECRET_KEY_BASE" do
      System.put_env("ENCRYPTION_PASSWORD", "real-encryption-password")
      System.put_env("GUARDIAN_SECRET_KEY", "real-guardian-secret")
      System.put_env("SECRET_KEY_BASE", "CHANGE_ME_use_mix_phx_gen_secret")

      assert_raise RuntimeError, ~r/placeholder/i, fn ->
        read_prod_runtime_config()
      end
    end

    test "refuses to boot on a blank SECRET_KEY_BASE" do
      System.put_env("ENCRYPTION_PASSWORD", "real-encryption-password")
      System.put_env("GUARDIAN_SECRET_KEY", "real-guardian-secret")
      System.put_env("SECRET_KEY_BASE", "   ")

      assert_raise RuntimeError, ~r/SECRET_KEY_BASE is missing or blank/, fn ->
        read_prod_runtime_config()
      end
    end

    test "refuses to boot on a placeholder GUARDIAN_SECRET_KEY" do
      System.put_env("GUARDIAN_SECRET_KEY", "CHANGE_ME_use_mix_phx_gen_secret")
      System.put_env("SECRET_KEY_BASE", "real-phoenix-secret")

      assert_raise RuntimeError, ~r/placeholder/i, fn ->
        read_prod_runtime_config()
      end
    end

    test "refuses to boot when SECRET_KEY_BASE is unset even with a real GUARDIAN_SECRET_KEY" do
      System.put_env("ENCRYPTION_PASSWORD", "real-encryption-password")
      System.put_env("GUARDIAN_SECRET_KEY", "real-guardian-secret")
      System.delete_env("SECRET_KEY_BASE")

      assert_raise RuntimeError, ~r/SECRET_KEY_BASE is missing or blank/, fn ->
        read_prod_runtime_config()
      end
    end

    test "falls back to SECRET_KEY_BASE for encryption when ENCRYPTION_PASSWORD is blank" do
      System.put_env("GUARDIAN_SECRET_KEY", "real-guardian-secret")
      System.put_env("SECRET_KEY_BASE", "real-phoenix-secret")
      System.put_env("ENCRYPTION_PASSWORD", "")

      config = read_prod_runtime_config()

      assert config[:authify][:encryption_password] == "real-phoenix-secret"
    end
  end

  describe "encryption_password/1 in production" do
    test "uses ENCRYPTION_PASSWORD when set" do
      System.put_env("ENCRYPTION_PASSWORD", "real-encryption-password")
      System.put_env("SECRET_KEY_BASE", "real-phoenix-secret")

      assert Secrets.encryption_password(:prod) == "real-encryption-password"
    end

    test "falls back to SECRET_KEY_BASE when ENCRYPTION_PASSWORD is unset" do
      System.delete_env("ENCRYPTION_PASSWORD")
      System.put_env("SECRET_KEY_BASE", "real-phoenix-secret")

      assert Secrets.encryption_password(:prod) == "real-phoenix-secret"
    end

    test "refuses to boot when neither password is set" do
      System.delete_env("ENCRYPTION_PASSWORD")
      System.delete_env("SECRET_KEY_BASE")

      assert_raise RuntimeError, ~r/ENCRYPTION_PASSWORD.*SECRET_KEY_BASE/s, fn ->
        Secrets.encryption_password(:prod)
      end
    end

    test "treats blank and whitespace-only values as unset" do
      System.put_env("ENCRYPTION_PASSWORD", "  ")
      System.delete_env("SECRET_KEY_BASE")

      assert_raise RuntimeError, ~r/ENCRYPTION_PASSWORD.*SECRET_KEY_BASE/s, fn ->
        Secrets.encryption_password(:prod)
      end
    end

    test "rejects well-known placeholder values" do
      for placeholder <- [
            "dev_encryption_password_change_in_production",
            "CHANGE_ME_use_mix_phx_gen_secret"
          ] do
        System.put_env("ENCRYPTION_PASSWORD", placeholder)
        System.delete_env("SECRET_KEY_BASE")

        assert_raise RuntimeError,
                     ~r/ENCRYPTION_PASSWORD.*SECRET_KEY_BASE.*placeholder/s,
                     fn ->
                       Secrets.encryption_password(:prod)
                     end
      end
    end
  end

  describe "encryption_password/1 in dev/test" do
    test "uses ENCRYPTION_PASSWORD when set" do
      System.put_env("ENCRYPTION_PASSWORD", "real-encryption-password")
      System.delete_env("SECRET_KEY_BASE")

      for env <- [:dev, :test] do
        assert Secrets.encryption_password(env) == "real-encryption-password"
      end
    end

    test "falls back to SECRET_KEY_BASE when ENCRYPTION_PASSWORD is unset" do
      System.delete_env("ENCRYPTION_PASSWORD")
      System.put_env("SECRET_KEY_BASE", "real-phoenix-secret")

      assert Secrets.encryption_password(:test) == "real-phoenix-secret"
    end

    test "boots with a local-only key when nothing is set" do
      System.delete_env("ENCRYPTION_PASSWORD")
      System.delete_env("SECRET_KEY_BASE")

      key = Secrets.encryption_password(:test)

      assert is_binary(key)
      assert key != ""
      refute key == @public_placeholder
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
