defmodule Authify.SecretsTest do
  # Mutates process-global environment variables, so this cannot run async
  # alongside other cases.
  use ExUnit.Case, async: false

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

    test "boots with a local-only key when nothing is set" do
      System.delete_env("GUARDIAN_SECRET_KEY")
      System.delete_env("SECRET_KEY_BASE")

      key = Secrets.guardian_secret_key(:test)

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
      source = File.read!(Path.join(__DIR__, "../../config/config.exs"))

      refute source =~ @public_placeholder
      refute source =~ "secret_key:"
    end
  end

  describe "runtime configuration" do
    test "the boot-time runtime config supplies the Guardian secret" do
      secret_key = Application.get_env(:authify, Authify.Guardian, [])[:secret_key]

      assert is_binary(secret_key)
      assert secret_key != ""
      refute secret_key == @public_placeholder
    end
  end
end
