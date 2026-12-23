defmodule AuthifyWeb.SessionControllerTest do
  use AuthifyWeb.ConnCase, async: true

  import Authify.AccountsFixtures

  alias Authify.Accounts
  alias Authify.TOTPTestHelper

  setup do
    TOTPTestHelper.pin_clock()
  end

  describe "GET /login" do
    test "displays login form", %{conn: conn} do
      conn = get(conn, ~p"/login")
      assert html_response(conn, 200) =~ "Sign In"
      assert html_response(conn, 200) =~ "Organization"
      assert html_response(conn, 200) =~ "Email Address"
      assert html_response(conn, 200) =~ "Password"
    end

    test "clears expired JWT from session to prevent redirect loop", %{conn: conn} do
      # Simulate a browser that has an expired JWT in its session cookie
      conn =
        Plug.Test.init_test_session(conn, %{"guardian_default_token" => "expired.invalid.jwt"})

      first_conn = get(conn, ~p"/login")

      # Should redirect (auth error), not loop
      assert redirected_to(first_conn) == "/login"

      # The invalid JWT must be cleared from the session so the next request doesn't loop
      assert get_session(first_conn, :guardian_default_token) == nil

      # Following the redirect must render the login form (proves no loop)
      second_conn = get(recycle(first_conn), ~p"/login")
      assert html_response(second_conn, 200) =~ "Sign In"
    end

    test "redirects to dashboard when user is already authenticated", %{conn: conn} do
      # Create organization and user
      slug = "test-org-#{System.unique_integer([:positive])}"
      {:ok, organization} = Accounts.create_organization(%{name: "Test Org", slug: slug})

      user_attrs = %{
        "first_name" => "John",
        "last_name" => "Doe",
        "email" => "john-#{System.unique_integer([:positive])}@test.com",
        "password" => "SecureP@ssw0rd!",
        "password_confirmation" => "SecureP@ssw0rd!"
      }

      {:ok, user} = Accounts.create_user_with_role(user_attrs, organization.id, "user")

      # Authenticate the user
      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Authify.Guardian.Plug.sign_in(user)

      # Visit /login while already authenticated
      conn = get(conn, ~p"/login")

      # Should redirect to their dashboard, not show login form
      assert redirected_to(conn) == ~p"/#{organization.slug}/dashboard"

      # Should NOT be signed out (bug fix verification)
      assert Authify.Guardian.Plug.current_resource(conn) != nil
    end

    test "redirects to current organization when user has switched context", %{conn: conn} do
      # Create two organizations
      suffix = System.unique_integer([:positive])
      {:ok, org1} = Accounts.create_organization(%{name: "Org 1", slug: "org-1-#{suffix}"})
      {:ok, org2} = Accounts.create_organization(%{name: "Org 2", slug: "org-2-#{suffix}"})

      # Create a global admin user in org1
      user_attrs = %{
        "first_name" => "Admin",
        "last_name" => "User",
        "email" => "admin-#{suffix}@test.com",
        "password" => "SecureP@ssw0rd!",
        "password_confirmation" => "SecureP@ssw0rd!",
        "super_admin" => true
      }

      {:ok, user} = Accounts.create_user_with_role(user_attrs, org1.id, "admin")

      # Authenticate the user and set current_organization_id to org2 (simulating "Switch To")
      conn =
        conn
        |> Plug.Test.init_test_session(%{current_organization_id: org2.id})
        |> Authify.Guardian.Plug.sign_in(user)

      # Visit /login while already authenticated with switched context
      conn = get(conn, ~p"/login")

      # Should redirect to org2's dashboard (the switched-to org), not org1 (user's primary org)
      assert redirected_to(conn) == ~p"/#{org2.slug}/dashboard"

      # Should NOT be signed out
      assert Authify.Guardian.Plug.current_resource(conn) != nil
    end
  end

  describe "POST /login" do
    test "logs in user with valid credentials", %{conn: conn} do
      # Create organization and user
      slug = "test-org-#{System.unique_integer([:positive])}"
      {:ok, organization} = Accounts.create_organization(%{name: "Test Org", slug: slug})

      email = "john-#{System.unique_integer([:positive])}@test.com"

      user_attrs = %{
        "first_name" => "John",
        "last_name" => "Doe",
        "email" => email,
        "password" => "SecureP@ssw0rd!",
        "password_confirmation" => "SecureP@ssw0rd!"
      }

      {:ok, _user} = Accounts.create_user_with_role(user_attrs, organization.id, "user")

      login_params = %{
        "organization_slug" => slug,
        "email" => email,
        "password" => "SecureP@ssw0rd!"
      }

      conn = post(conn, ~p"/login", login: login_params)

      assert redirected_to(conn) == ~p"/#{organization.slug}/user/dashboard"
      assert Phoenix.Flash.get(conn.assigns.flash, :info) =~ "Welcome back!"
    end

    test "redirects to password change when a reset is required", %{conn: conn} do
      slug = "test-org-#{System.unique_integer([:positive])}"
      {:ok, organization} = Accounts.create_organization(%{name: "Test Org", slug: slug})

      email = "john-#{System.unique_integer([:positive])}@test.com"

      user_attrs = %{
        "first_name" => "John",
        "last_name" => "Doe",
        "email" => email,
        "password" => "SecureP@ssw0rd!",
        "password_confirmation" => "SecureP@ssw0rd!"
      }

      {:ok, user} = Accounts.create_user_with_role(user_attrs, organization.id, "user")
      {:ok, _user} = Accounts.force_password_reset(user)

      login_params = %{
        "organization_slug" => slug,
        "email" => email,
        "password" => "SecureP@ssw0rd!"
      }

      conn = post(conn, ~p"/login", login: login_params)

      assert redirected_to(conn) == ~p"/#{organization.slug}/profile/password"
      assert Phoenix.Flash.get(conn.assigns.flash, :warning) =~ "must change your password"
    end

    test "a required password reset ignores a pending return_to destination", %{conn: conn} do
      slug = "test-org-#{System.unique_integer([:positive])}"
      {:ok, organization} = Accounts.create_organization(%{name: "Test Org", slug: slug})

      email = "john-#{System.unique_integer([:positive])}@test.com"

      user_attrs = %{
        "first_name" => "John",
        "last_name" => "Doe",
        "email" => email,
        "password" => "SecureP@ssw0rd!",
        "password_confirmation" => "SecureP@ssw0rd!"
      }

      {:ok, user} = Accounts.create_user_with_role(user_attrs, organization.id, "user")
      {:ok, _user} = Accounts.force_password_reset(user)

      login_params = %{
        "organization_slug" => slug,
        "email" => email,
        "password" => "SecureP@ssw0rd!"
      }

      conn =
        conn
        |> get(~p"/login", return_to: "/#{organization.slug}/dashboard")
        |> recycle()
        |> post(~p"/login", login: login_params)

      assert redirected_to(conn) == ~p"/#{organization.slug}/profile/password"
    end

    test "shows error with invalid organization", %{conn: conn} do
      login_params = %{
        "organization_slug" => "nonexistent",
        "email" => unique_email("john@test.com"),
        "password" => "SecureP@ssw0rd!"
      }

      conn = post(conn, ~p"/login", login: login_params)

      assert html_response(conn, 200) =~ "Sign In"
      assert Phoenix.Flash.get(conn.assigns.flash, :error) =~ "Organization not found"
    end

    test "shows error with invalid credentials", %{conn: conn} do
      # Create organization
      slug = "test-org-#{System.unique_integer([:positive])}"
      {:ok, organization} = Accounts.create_organization(%{name: "Test Org", slug: slug})

      email = "john-#{System.unique_integer([:positive])}@test.com"

      user_attrs = %{
        "first_name" => "John",
        "last_name" => "Doe",
        "email" => email,
        "password" => "SecureP@ssw0rd!",
        "password_confirmation" => "SecureP@ssw0rd!"
      }

      {:ok, _user} = Accounts.create_user_with_role(user_attrs, organization.id, "user")

      login_params = %{
        "organization_slug" => slug,
        "email" => email,
        "password" => "wrong_password"
      }

      conn = post(conn, ~p"/login", login: login_params)

      assert html_response(conn, 200) =~ "Sign In"
      assert Phoenix.Flash.get(conn.assigns.flash, :error) =~ "Invalid email or password"
    end

    test "shows error with non-existent user", %{conn: conn} do
      # Create organization but no user
      slug = "test-org-#{System.unique_integer([:positive])}"
      {:ok, _organization} = Accounts.create_organization(%{name: "Test Org", slug: slug})

      login_params = %{
        "organization_slug" => slug,
        "email" => unique_email("nonexistent@test.com"),
        "password" => "SecureP@ssw0rd!"
      }

      conn = post(conn, ~p"/login", login: login_params)

      assert html_response(conn, 200) =~ "Sign In"
      assert Phoenix.Flash.get(conn.assigns.flash, :error) =~ "Invalid email or password"
    end

    test "redirects to MFA verification when TOTP is enabled", %{conn: conn} do
      # Create organization and user
      slug = "test-org-#{System.unique_integer([:positive])}"
      {:ok, organization} = Accounts.create_organization(%{name: "Test Org", slug: slug})

      email = "john-#{System.unique_integer([:positive])}@test.com"

      user_attrs = %{
        "first_name" => "John",
        "last_name" => "Doe",
        "email" => email,
        "password" => "SecureP@ssw0rd!",
        "password_confirmation" => "SecureP@ssw0rd!"
      }

      {:ok, user} = Accounts.create_user_with_role(user_attrs, organization.id, "user")

      # Enable TOTP for user
      {:ok, secret} = Authify.MFA.setup_totp(user)
      code = TOTPTestHelper.verification_code(secret)
      {:ok, _user, _codes} = Authify.MFA.complete_totp_setup(user, code, secret)

      login_params = %{
        "organization_slug" => slug,
        "email" => email,
        "password" => "SecureP@ssw0rd!"
      }

      conn = post(conn, ~p"/login", login: login_params)

      # Should redirect to MFA verification
      assert redirected_to(conn) == ~p"/mfa/verify"
      assert Phoenix.Flash.get(conn.assigns.flash, :info) =~ "authentication code"

      # Verify session contains MFA pending info
      assert get_session(conn, :mfa_pending_user_id) == user.id
      assert get_session(conn, :mfa_pending_organization_id) == organization.id
    end

    test "completes login when TOTP is enabled but trusted device exists", %{conn: conn} do
      # Create organization and user
      slug = "test-org-#{System.unique_integer([:positive])}"
      {:ok, organization} = Accounts.create_organization(%{name: "Test Org", slug: slug})

      email = "john-#{System.unique_integer([:positive])}@test.com"

      user_attrs = %{
        "first_name" => "John",
        "last_name" => "Doe",
        "email" => email,
        "password" => "SecureP@ssw0rd!",
        "password_confirmation" => "SecureP@ssw0rd!"
      }

      {:ok, user} = Accounts.create_user_with_role(user_attrs, organization.id, "user")

      # Enable TOTP for user
      {:ok, secret} = Authify.MFA.setup_totp(user)
      code = TOTPTestHelper.verification_code(secret)
      {:ok, user, _codes} = Authify.MFA.complete_totp_setup(user, code, secret)

      # Create trusted device
      {:ok, _device, plaintext_token} =
        Authify.MFA.create_trusted_device(user, %{
          device_name: "Test Device",
          ip_address: "127.0.0.1",
          user_agent: "Test User Agent"
        })

      login_params = %{
        "organization_slug" => slug,
        "email" => email,
        "password" => "SecureP@ssw0rd!"
      }

      # Set trusted device token in session
      conn =
        conn
        |> Plug.Test.init_test_session(%{mfa_trusted_device_token: plaintext_token})
        |> post(~p"/login", login: login_params)

      # Should complete login and skip MFA verification
      assert redirected_to(conn) == ~p"/#{organization.slug}/user/dashboard"
      assert Phoenix.Flash.get(conn.assigns.flash, :info) =~ "Welcome back!"
    end

    test "honors a valid return_to destination after login", %{conn: conn} do
      slug = "test-org-#{System.unique_integer([:positive])}"
      {:ok, organization} = Accounts.create_organization(%{name: "Test Org", slug: slug})

      email = "john-#{System.unique_integer([:positive])}@test.com"

      user_attrs = %{
        "first_name" => "John",
        "last_name" => "Doe",
        "email" => email,
        "password" => "SecureP@ssw0rd!",
        "password_confirmation" => "SecureP@ssw0rd!"
      }

      {:ok, _user} = Accounts.create_user_with_role(user_attrs, organization.id, "user")

      destination = "/#{organization.slug}/groups/42/members"

      login_params = %{
        "organization_slug" => slug,
        "email" => email,
        "password" => "SecureP@ssw0rd!"
      }

      conn =
        conn
        |> get(~p"/login", return_to: destination)
        |> recycle()
        |> post(~p"/login", login: login_params)

      assert redirected_to(conn) == destination
    end

    test "ignores an unsafe return_to destination after login", %{conn: conn} do
      slug = "test-org-#{System.unique_integer([:positive])}"
      {:ok, organization} = Accounts.create_organization(%{name: "Test Org", slug: slug})

      email = "john-#{System.unique_integer([:positive])}@test.com"

      user_attrs = %{
        "first_name" => "John",
        "last_name" => "Doe",
        "email" => email,
        "password" => "SecureP@ssw0rd!",
        "password_confirmation" => "SecureP@ssw0rd!"
      }

      {:ok, _user} = Accounts.create_user_with_role(user_attrs, organization.id, "user")

      login_params = %{
        "organization_slug" => slug,
        "email" => email,
        "password" => "SecureP@ssw0rd!"
      }

      conn =
        conn
        |> get(~p"/login", return_to: "https://attacker.example/steal")
        |> recycle()
        |> post(~p"/login", login: login_params)

      assert redirected_to(conn) == ~p"/#{organization.slug}/user/dashboard"
    end

    test "does not overflow the session cookie for an oversized return_to", %{conn: conn} do
      oversized = "/" <> String.duplicate("a", 8000)

      conn = get(conn, ~p"/login", return_to: oversized)

      # Must render the form rather than raising Plug.Conn.CookieOverflowError,
      # and the unsafe value must not be stored.
      assert html_response(conn, 200) =~ "Sign In"
      assert get_session(conn, :return_to) == nil
    end

    test "carries return_to through the MFA detour and redirects there", %{conn: conn} do
      slug = "test-org-#{System.unique_integer([:positive])}"
      {:ok, organization} = Accounts.create_organization(%{name: "Test Org", slug: slug})

      email = "john-#{System.unique_integer([:positive])}@test.com"

      user_attrs = %{
        "first_name" => "John",
        "last_name" => "Doe",
        "email" => email,
        "password" => "SecureP@ssw0rd!",
        "password_confirmation" => "SecureP@ssw0rd!"
      }

      {:ok, user} = Accounts.create_user_with_role(user_attrs, organization.id, "user")

      {:ok, secret} = Authify.MFA.setup_totp(user)
      code = TOTPTestHelper.verification_code(secret)
      {:ok, _user, _codes} = Authify.MFA.complete_totp_setup(user, code, secret)

      destination = "/#{organization.slug}/groups/42/members"

      login_params = %{
        "organization_slug" => slug,
        "email" => email,
        "password" => "SecureP@ssw0rd!"
      }

      # Password step redirects to MFA, preserving the requested destination
      conn =
        conn
        |> get(~p"/login", return_to: destination)
        |> recycle()
        |> post(~p"/login", login: login_params)

      assert redirected_to(conn) == ~p"/mfa/verify"
      assert get_session(conn, :return_to) == destination

      # Completing MFA resumes the original destination rather than the dashboard
      verify_code = TOTPTestHelper.verification_code(secret)

      conn =
        post(conn, ~p"/mfa/verify", %{
          "totp_code" => verify_code
        })

      assert redirected_to(conn) == destination
      assert get_session(conn, :return_to) == nil
    end
  end

  describe "DELETE /logout" do
    test "logs out the user", %{conn: conn} do
      # Create organization and user
      slug = "test-org-#{System.unique_integer([:positive])}"
      {:ok, organization} = Accounts.create_organization(%{name: "Test Org", slug: slug})

      email = "john-#{System.unique_integer([:positive])}@test.com"

      user_attrs = %{
        "first_name" => "John",
        "last_name" => "Doe",
        "email" => email,
        "password" => "SecureP@ssw0rd!",
        "password_confirmation" => "SecureP@ssw0rd!"
      }

      {:ok, user} = Accounts.create_user_with_role(user_attrs, organization.id, "user")

      # Log in the user first
      conn = Authify.Guardian.Plug.sign_in(conn, user)

      # Now log out
      conn = delete(conn, ~p"/logout")

      assert redirected_to(conn) == ~p"/"
      assert Phoenix.Flash.get(conn.assigns.flash, :info) =~ "logged out"
    end
  end

  describe "POST /login with MFA requirements" do
    test "redirects to MFA setup when organization requires MFA and user doesn't have it", %{
      conn: conn
    } do
      # Create organization
      slug = "test-org-#{System.unique_integer([:positive])}"
      {:ok, organization} = Accounts.create_organization(%{name: "Test Org", slug: slug})

      # Create configuration and set require_mfa to true
      _config =
        Authify.Configurations.get_or_create_configuration(
          "organization",
          organization.id,
          "organization"
        )

      {:ok, _setting} =
        Authify.Configurations.set_setting("organization", organization.id, :require_mfa, true)

      # Create user without MFA
      email = "john-#{System.unique_integer([:positive])}@test.com"

      user_attrs = %{
        "first_name" => "John",
        "last_name" => "Doe",
        "email" => email,
        "password" => "SecureP@ssw0rd!",
        "password_confirmation" => "SecureP@ssw0rd!"
      }

      {:ok, user} = Accounts.create_user_with_role(user_attrs, organization.id, "user")

      # Verify user doesn't have TOTP enabled
      refute Authify.Accounts.User.totp_enabled?(user)

      # Attempt to log in
      login_params = %{
        "organization_slug" => slug,
        "email" => email,
        "password" => "SecureP@ssw0rd!"
      }

      conn = post(conn, ~p"/login", login: login_params)

      # Should redirect to MFA setup
      assert redirected_to(conn) == ~p"/#{slug}/profile/mfa/setup"
      assert Phoenix.Flash.get(conn.assigns.flash, :warning) =~ "organization requires"

      # Session should have MFA setup flags
      assert get_session(conn, :mfa_setup_required) == true
      assert get_session(conn, :mfa_pending_user_id) == user.id
      assert get_session(conn, :mfa_pending_organization_id) == organization.id
    end

    test "allows login when MFA is not required", %{conn: conn} do
      # Create organization
      slug = "test-org-#{System.unique_integer([:positive])}"
      {:ok, organization} = Accounts.create_organization(%{name: "Test Org", slug: slug})

      # Create configuration and ensure require_mfa is false (default)
      _config =
        Authify.Configurations.get_or_create_configuration(
          "organization",
          organization.id,
          "organization"
        )

      {:ok, _setting} =
        Authify.Configurations.set_setting("organization", organization.id, :require_mfa, false)

      # Create user without MFA
      email = "john-#{System.unique_integer([:positive])}@test.com"

      user_attrs = %{
        "first_name" => "John",
        "last_name" => "Doe",
        "email" => email,
        "password" => "SecureP@ssw0rd!",
        "password_confirmation" => "SecureP@ssw0rd!"
      }

      {:ok, _user} = Accounts.create_user_with_role(user_attrs, organization.id, "user")

      # Attempt to log in
      login_params = %{
        "organization_slug" => slug,
        "email" => email,
        "password" => "SecureP@ssw0rd!"
      }

      conn = post(conn, ~p"/login", login: login_params)

      # Should complete normal login
      assert redirected_to(conn) == ~p"/#{slug}/user/dashboard"
      assert Phoenix.Flash.get(conn.assigns.flash, :info) =~ "Welcome back"
    end

    test "proceeds to MFA verification when MFA is required and user has it enabled", %{
      conn: conn
    } do
      # Create organization with MFA required
      slug = "test-org-#{System.unique_integer([:positive])}"
      {:ok, organization} = Accounts.create_organization(%{name: "Test Org", slug: slug})

      # Create configuration and set require_mfa
      _config =
        Authify.Configurations.get_or_create_configuration(
          "organization",
          organization.id,
          "organization"
        )

      {:ok, _setting} =
        Authify.Configurations.set_setting("organization", organization.id, :require_mfa, true)

      # Create user
      email = "john-#{System.unique_integer([:positive])}@test.com"

      user_attrs = %{
        "first_name" => "John",
        "last_name" => "Doe",
        "email" => email,
        "password" => "SecureP@ssw0rd!",
        "password_confirmation" => "SecureP@ssw0rd!"
      }

      {:ok, user} = Accounts.create_user_with_role(user_attrs, organization.id, "user")

      # Enable TOTP for user
      {:ok, secret} = Authify.MFA.setup_totp(user)
      valid_code = TOTPTestHelper.verification_code(secret)
      {:ok, _user, _codes} = Authify.MFA.complete_totp_setup(user, valid_code, secret)

      # Attempt to log in
      login_params = %{
        "organization_slug" => slug,
        "email" => email,
        "password" => "SecureP@ssw0rd!"
      }

      conn = post(conn, ~p"/login", login: login_params)

      # Should redirect to MFA verification (not setup)
      assert redirected_to(conn) == ~p"/mfa/verify"
      assert Phoenix.Flash.get(conn.assigns.flash, :info) =~ "authentication code"
    end
  end

  describe "session revocation" do
    test "forcing a password reset invalidates an existing session", %{conn: conn} do
      organization = organization_fixture()
      user = user_for_organization_fixture(organization)

      # Establish a session for the user, then force a reset.
      conn =
        conn
        |> log_in_user(user)
        |> put_session(:current_organization_id, organization.id)

      {:ok, _user} = Accounts.force_password_reset(user)

      conn = get(conn, ~p"/#{organization.slug}/dashboard")

      # The stale token is rejected and the user is sent back to the login page.
      assert redirected_to(conn) == ~p"/login"
      assert Phoenix.Flash.get(conn.assigns.flash, :error) =~ "Authentication required"
    end
  end

  describe "password reset enforcement" do
    test "a user who must change their password is redirected from other pages", %{conn: conn} do
      organization = organization_fixture()
      user = user_for_organization_fixture(organization)
      {:ok, flagged_user} = Accounts.force_password_reset(user)

      conn =
        conn
        |> log_in_user(Accounts.get_user!(flagged_user.id))
        |> put_session(:current_organization_id, organization.id)

      conn = get(conn, ~p"/#{organization.slug}/dashboard")

      assert redirected_to(conn) == ~p"/#{organization.slug}/profile/password"
      assert Phoenix.Flash.get(conn.assigns.flash, :warning) =~ "must change your password"
    end

    test "a user who must change their password can reach the password page", %{conn: conn} do
      organization = organization_fixture()
      user = user_for_organization_fixture(organization)
      {:ok, flagged_user} = Accounts.force_password_reset(user)

      conn =
        conn
        |> log_in_user(Accounts.get_user!(flagged_user.id))
        |> put_session(:current_organization_id, organization.id)

      conn = get(conn, ~p"/#{organization.slug}/profile/password")

      assert html_response(conn, 200) =~ "Change Password"
    end

    test "access is restored once the password has been changed", %{conn: conn} do
      organization = organization_fixture()
      user = user_for_organization_fixture(organization)
      {:ok, flagged_user} = Accounts.force_password_reset(user)

      conn =
        conn
        |> log_in_user(Accounts.get_user!(flagged_user.id))
        |> put_session(:current_organization_id, organization.id)

      conn =
        patch(conn, ~p"/#{organization.slug}/profile/password", %{
          "user" => %{
            "current_password" => "SecureP@ssw0rd!",
            "password" => "BrandNewP@ss1!",
            "password_confirmation" => "BrandNewP@ss1!"
          }
        })

      assert redirected_to(conn) == ~p"/#{organization.slug}/profile"

      # The (re-issued) session can now reach the dashboard again.
      conn = get(recycle(conn), ~p"/#{organization.slug}/dashboard")
      assert html_response(conn, 200)
    end

    test "a user who must change their password can still log out", %{conn: conn} do
      organization = organization_fixture()
      user = user_for_organization_fixture(organization)
      {:ok, flagged_user} = Accounts.force_password_reset(user)

      conn =
        conn
        |> log_in_user(Accounts.get_user!(flagged_user.id))
        |> put_session(:current_organization_id, organization.id)

      conn = delete(conn, ~p"/logout")

      assert redirected_to(conn) == ~p"/"
      assert Phoenix.Flash.get(conn.assigns.flash, :info) =~ "logged out"
    end
  end
end
