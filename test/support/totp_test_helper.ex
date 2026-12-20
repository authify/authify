defmodule Authify.TOTPTestHelper do
  @moduledoc """
  Deterministic TOTP helpers for tests.

  `Authify.MFA` reads the process-scoped `:authify_mfa_totp_now_ms` pin when
  verifying TOTP codes. Tests must pin the same fixed instant when generating
  codes so a code cannot cross a 30-second TOTP window boundary between
  generation and verification.
  """

  # Fixed instant (2026-01-01T00:00:00Z) shared by the code generator and the
  # server-side verifier.
  @totp_now_ms 1_767_225_600_000
  @totp_now_seconds div(@totp_now_ms, 1_000)

  @doc """
  Pins the TOTP clock for the current test process.

  The pin is process-scoped rather than Application env because TOTP test
  modules run with `async: true` alongside sibling tests using the real clock.
  """
  def pin_clock do
    Process.put(:authify_mfa_totp_now_ms, @totp_now_ms)
    :ok
  end

  @doc """
  Generates a TOTP code at the pinned test-clock instant.
  """
  def verification_code(secret) when is_binary(secret) do
    NimbleTOTP.verification_code(secret, time: @totp_now_seconds)
  end
end
