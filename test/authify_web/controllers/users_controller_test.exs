defmodule AuthifyWeb.UsersControllerTest do
  use AuthifyWeb.ConnCase, async: true

  import Authify.AccountsFixtures

  alias Authify.Accounts
  alias Authify.Accounts.User
  alias Authify.Guardian
  alias Authify.TOTPTestHelper

  setup do
    TOTPTestHelper.pin_clock()
  end

  describe "disable_user" do
    test "admin can disable another user", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      regular_user = user_for_organization_fixture(organization)

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      conn = patch(conn, ~p"/#{organization.slug}/users/#{regular_user.id}/disable")

      assert redirected_to(conn) == ~p"/#{organization.slug}/users/#{regular_user.id}"
      assert Phoenix.Flash.get(conn.assigns.flash, :info) =~ "has been disabled"

      # Verify user is actually disabled
      updated_user = Accounts.get_user!(regular_user.id)
      refute updated_user.active
    end

    test "user cannot disable themselves", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      conn = patch(conn, ~p"/#{organization.slug}/users/#{admin_user.id}/disable")

      # Should redirect to the user page
      assert redirected_to(conn) == ~p"/#{organization.slug}/users/#{admin_user.id}"

      # The guard must actually stop the disable: the account stays active
      assert Accounts.get_user!(admin_user.id).active
    end
  end

  describe "enable_user" do
    test "admin can enable a disabled user", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      disabled_user = user_for_organization_fixture(organization, %{"active" => false})

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      conn = patch(conn, ~p"/#{organization.slug}/users/#{disabled_user.id}/enable")

      assert redirected_to(conn) == ~p"/#{organization.slug}/users/#{disabled_user.id}"
      assert Phoenix.Flash.get(conn.assigns.flash, :info) =~ "has been enabled"

      # Verify user is actually enabled
      updated_user = Accounts.get_user!(disabled_user.id)
      assert updated_user.active
    end
  end

  describe "force_password_reset" do
    test "admin forcing a password reset flags the target user", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      regular_user = user_for_organization_fixture(organization)

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      conn = post(conn, ~p"/#{organization.slug}/users/#{regular_user.id}/reset_password")

      assert redirected_to(conn) == ~p"/#{organization.slug}/users/#{regular_user.id}"

      assert Phoenix.Flash.get(conn.assigns.flash, :info) =~
               "Password reset initiated"

      # The flag must actually persist (regression test for the previous no-op)
      assert Accounts.get_user!(regular_user.id).password_reset_required
    end
  end

  describe "new user creation" do
    test "admin can access new user form", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      conn = get(conn, ~p"/#{organization.slug}/users/new")
      assert html_response(conn, 200) =~ "Create User"
      assert html_response(conn, 200) =~ "Role"
    end

    test "non-admin cannot access new user form", %{conn: conn} do
      organization = organization_fixture()
      _admin_user = admin_user_fixture(organization)
      regular_user = user_for_organization_fixture(organization)

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(regular_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, regular_user)

      conn = get(conn, ~p"/#{organization.slug}/users/new")
      assert redirected_to(conn) == "/#{organization.slug}/dashboard"

      assert Phoenix.Flash.get(conn.assigns.flash, :error) =~
               "Access denied. Admin privileges required."
    end

    test "can access new user form in global organization", %{conn: conn} do
      global_org =
        Accounts.get_organization_by_slug("authify-global") ||
          organization_fixture(%{slug: "authify-global", name: "Global"})

      admin_user = admin_user_fixture(global_org)

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, global_org.id)
        |> assign(:current_organization, global_org)
        |> assign(:current_user, admin_user)

      conn = get(conn, ~p"/#{global_org.slug}/users/new")
      assert html_response(conn, 200) =~ "Create User"
      assert html_response(conn, 200) =~ "Role"
    end
  end

  describe "GET /users - index page" do
    test "admin can view organization users index", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      regular_user = user_for_organization_fixture(organization)

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      conn = get(conn, ~p"/#{organization.slug}/users")

      assert html_response(conn, 200) =~ "Users"
      assert html_response(conn, 200) =~ User.get_primary_email_value(admin_user)
      assert html_response(conn, 200) =~ User.get_primary_email_value(regular_user)
      assert html_response(conn, 200) =~ organization.name
    end

    test "regular user cannot access users index (admin-only)", %{conn: conn} do
      organization = organization_fixture()
      _admin_user = admin_user_fixture(organization)
      regular_user = user_for_organization_fixture(organization)

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(regular_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, regular_user)

      conn = get(conn, ~p"/#{organization.slug}/users")

      assert redirected_to(conn) == "/#{organization.slug}/dashboard"
      assert Phoenix.Flash.get(conn.assigns.flash, :error) =~ "Access denied"
    end

    test "global admin can view all global admins", %{conn: conn} do
      # Create or get the global organization
      global_org =
        Accounts.get_organization_by_slug("authify-global") ||
          elem(Accounts.create_organization(%{name: "Global", slug: "authify-global"}), 1)

      global_admin_attrs = %{
        "first_name" => "Global",
        "last_name" => "Admin",
        "username" => unique_username("globaladmin"),
        "emails" => [
          %{"value" => unique_email("globaladmin@test.com"), "type" => "work", "primary" => true}
        ],
        "password" => "SecureP@ssw0rd!",
        "password_confirmation" => "SecureP@ssw0rd!"
      }

      {:ok, global_admin} =
        Accounts.create_user_with_role(global_admin_attrs, global_org.id, "admin")

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(global_admin)
        |> put_session(:current_organization_id, global_org.id)
        |> assign(:current_organization, global_org)
        |> assign(:current_user, global_admin)

      conn = get(conn, ~p"/#{global_org.slug}/users")

      assert html_response(conn, 200) =~ "Global Admins"
      assert html_response(conn, 200) =~ User.get_primary_email_value(global_admin)
      assert html_response(conn, 200) =~ "Global"
    end

    test "redirects unauthenticated user to login", %{conn: conn} do
      organization = organization_fixture()
      conn = get(conn, ~p"/#{organization.slug}/users")
      assert redirected_to(conn) == "/login"
      assert Phoenix.Flash.get(conn.assigns.flash, :error) =~ "Authentication required"
    end
  end

  describe "GET /users/:id - show page" do
    test "admin can view user in same organization", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      regular_user = user_for_organization_fixture(organization)

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      conn = get(conn, ~p"/#{organization.slug}/users/#{regular_user.id}")

      assert html_response(conn, 200) =~ User.get_primary_email_value(regular_user)
      assert html_response(conn, 200) =~ regular_user.first_name
      assert html_response(conn, 200) =~ "User Details"
    end

    test "regular user cannot access user show page (admin-only)", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      regular_user = user_for_organization_fixture(organization)

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(regular_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, regular_user)

      conn = get(conn, ~p"/#{organization.slug}/users/#{admin_user.id}")

      assert redirected_to(conn) == "/#{organization.slug}/dashboard"
      assert Phoenix.Flash.get(conn.assigns.flash, :error) =~ "Access denied"
    end

    test "global admin can view any user", %{conn: conn} do
      # Create regular organization and user
      organization = organization_fixture()
      regular_user = user_for_organization_fixture(organization)

      # Create global organization and admin
      global_org =
        Accounts.get_organization_by_slug("authify-global") ||
          elem(Accounts.create_organization(%{name: "Global", slug: "authify-global"}), 1)

      global_admin_attrs = %{
        "first_name" => "Global",
        "last_name" => "Admin",
        "username" => unique_username("globaladmin"),
        "emails" => [
          %{"value" => unique_email("globaladmin@test.com"), "type" => "work", "primary" => true}
        ],
        "password" => "SecureP@ssw0rd!",
        "password_confirmation" => "SecureP@ssw0rd!"
      }

      {:ok, global_admin} =
        Accounts.create_user_with_role(global_admin_attrs, global_org.id, "admin")

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(global_admin)
        |> put_session(:current_organization_id, global_org.id)
        |> assign(:current_organization, global_org)
        |> assign(:current_user, global_admin)

      conn = get(conn, ~p"/#{global_org.slug}/users/#{regular_user.id}")

      assert html_response(conn, 200) =~ User.get_primary_email_value(regular_user)
      assert html_response(conn, 200) =~ regular_user.first_name
      assert html_response(conn, 200) =~ "User Details"
    end

    test "shows 404 when user doesn't belong to organization", %{conn: conn} do
      organization1 = organization_fixture()
      organization2 = organization_fixture()
      admin_user = admin_user_fixture(organization1)
      other_org_user = user_for_organization_fixture(organization2)

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization1.id)
        |> assign(:current_organization, organization1)
        |> assign(:current_user, admin_user)

      conn = get(conn, ~p"/#{organization1.slug}/users/#{other_org_user.id}")

      assert conn.status == 404
    end

    test "redirects unauthenticated user to login", %{conn: conn} do
      organization = organization_fixture()
      user = user_for_organization_fixture(organization)

      conn = get(conn, ~p"/#{organization.slug}/users/#{user.id}")
      assert redirected_to(conn) == "/login"
      assert Phoenix.Flash.get(conn.assigns.flash, :error) =~ "Authentication required"
    end
  end

  describe "create user" do
    test "admin can create user with valid params", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)

      user_params = %{
        "first_name" => "John",
        "last_name" => "Doe",
        "email" => unique_email("john.doe@example.com"),
        "password" => "SecureP@ssw0rd!",
        "password_confirmation" => "SecureP@ssw0rd!",
        "role" => "user"
      }

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      conn = post(conn, ~p"/#{organization.slug}/users", user: user_params)

      assert %{id: id} = redirected_params(conn)
      assert redirected_to(conn) == ~p"/#{organization.slug}/users/#{id}"
      assert Phoenix.Flash.get(conn.assigns.flash, :info) =~ "created successfully"

      # Verify user was created and added to organization
      created_user = Accounts.get_user!(id)
      assert User.get_primary_email_value(created_user) == unique_email("john.doe@example.com")
      assert created_user.first_name == "John"
      assert created_user.last_name == "Doe"
      assert created_user.active

      # Verify user is in the organization with correct role
      assert created_user.organization_id == organization.id
      assert created_user.role == "user"
    end

    test "created user is sent an email verification link", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)

      user_params = %{
        "first_name" => "John",
        "last_name" => "Doe",
        "email" => unique_email("verify-me@example.com"),
        "password" => "SecureP@ssw0rd!",
        "password_confirmation" => "SecureP@ssw0rd!",
        "role" => "user"
      }

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      conn = post(conn, ~p"/#{organization.slug}/users", user: user_params)

      assert %{id: id} = redirected_params(conn)
      created_user = Accounts.get_user!(id)

      # Creating a user triggers the email verification workflow
      {event_tasks, _} =
        Authify.Tasks.list_tasks(organization.id,
          type: "event",
          action: "email_verification_needed"
        )

      assert Enum.any?(event_tasks, &(&1.params["user_id"] == created_user.id))
    end

    test "admin can create admin user", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)

      user_params = %{
        "first_name" => "Jane",
        "last_name" => "Admin",
        "email" => unique_email("jane.admin@example.com"),
        "password" => "SecureP@ssw0rd!",
        "password_confirmation" => "SecureP@ssw0rd!",
        "role" => "admin"
      }

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      conn = post(conn, ~p"/#{organization.slug}/users", user: user_params)

      assert %{id: id} = redirected_params(conn)
      created_user = Accounts.get_user!(id)

      # Verify user is admin in the organization
      assert created_user.organization_id == organization.id
      assert created_user.role == "admin"
    end

    test "admin receives error with invalid user params", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)

      invalid_params = %{
        "first_name" => "",
        "email" => "invalid-email",
        "password" => "weak",
        "password_confirmation" => "different"
      }

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      conn = post(conn, ~p"/#{organization.slug}/users", user: invalid_params)

      assert html_response(conn, 200) =~ "Create User"
      # Should show validation errors
    end

    test "creates user without a username by generating one", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)

      user_params = %{
        "first_name" => "Web",
        "last_name" => "NoName",
        "email" => unique_email("web.no-name@example.com"),
        "password" => "SecureP@ssw0rd!",
        "password_confirmation" => "SecureP@ssw0rd!",
        "role" => "user"
      }

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      conn = post(conn, ~p"/#{organization.slug}/users", user: user_params)

      assert %{id: id} = redirected_params(conn)

      created_user = Accounts.get_user!(id)
      assert is_binary(created_user.username)
      refute String.contains?(created_user.username, "@")
    end

    test "rejects user creation with a duplicate username", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)

      {:ok, existing} =
        Accounts.create_user_with_role(
          %{
            "emails" => [
              %{"value" => unique_email("taken@example.com"), "type" => "work", "primary" => true}
            ],
            "first_name" => "Taken",
            "last_name" => "Name",
            "password" => "SecureP@ssw0rd!",
            "password_confirmation" => "SecureP@ssw0rd!"
          },
          organization.id
        )

      user_params = %{
        "first_name" => "Web",
        "last_name" => "Dupe",
        "email" => unique_email("web.dupe@example.com"),
        "username" => existing.username,
        "password" => "SecureP@ssw0rd!",
        "password_confirmation" => "SecureP@ssw0rd!",
        "role" => "user"
      }

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      conn = post(conn, ~p"/#{organization.slug}/users", user: user_params)

      assert html_response(conn, 200) =~ "Create User"
    end

    test "non-admin cannot create users", %{conn: conn} do
      organization = organization_fixture()
      _admin_user = admin_user_fixture(organization)
      regular_user = user_for_organization_fixture(organization)

      user_params = %{
        "first_name" => "John",
        "last_name" => "Doe",
        "email" => unique_email("john.doe@example.com"),
        "password" => "SecureP@ssw0rd!",
        "password_confirmation" => "SecureP@ssw0rd!",
        "role" => "user"
      }

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(regular_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, regular_user)

      conn = post(conn, ~p"/#{organization.slug}/users", user: user_params)

      assert redirected_to(conn) == "/#{organization.slug}/dashboard"

      assert Phoenix.Flash.get(conn.assigns.flash, :error) =~
               "Access denied. Admin privileges required."
    end
  end

  describe "unlock_mfa" do
    test "admin can unlock a locked out user", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      regular_user = user_for_organization_fixture(organization)

      # Enable TOTP and create a lockout for the user
      {:ok, secret} = Authify.MFA.setup_totp(regular_user)
      code = TOTPTestHelper.verification_code(secret)
      {:ok, regular_user, _codes} = Authify.MFA.complete_totp_setup(regular_user, code, secret)

      # Create a lockout
      now = DateTime.utc_now() |> DateTime.truncate(:second)

      {:ok, _lockout} =
        Authify.Repo.insert(%Authify.MFA.TotpLockout{
          user_id: regular_user.id,
          failed_attempts: 5,
          locked_at: now,
          locked_until: DateTime.add(now, 3600, :second)
        })

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      conn = post(conn, ~p"/#{organization.slug}/users/#{regular_user.id}/mfa/unlock")

      assert redirected_to(conn) == ~p"/#{organization.slug}/users/#{regular_user.id}"
      assert Phoenix.Flash.get(conn.assigns.flash, :info) =~ "has been unlocked"

      # Verify lockout was removed
      assert {:ok, _user} = Authify.MFA.check_lockout(Authify.Accounts.get_user!(regular_user.id))
    end

    test "admin cannot unlock user from different organization", %{conn: conn} do
      organization1 = organization_fixture()
      organization2 = organization_fixture()
      admin_user = admin_user_fixture(organization1)
      other_org_user = user_for_organization_fixture(organization2)

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization1.id)
        |> assign(:current_organization, organization1)
        |> assign(:current_user, admin_user)

      conn = post(conn, ~p"/#{organization1.slug}/users/#{other_org_user.id}/mfa/unlock")

      assert conn.status == 404
    end
  end

  describe "edit user (admin form)" do
    test "admin can set team and title on a user", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      regular_user = user_for_organization_fixture(organization)

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      conn =
        put(conn, ~p"/#{organization.slug}/users/#{regular_user.id}", %{
          "user" => %{
            "first_name" => regular_user.first_name,
            "last_name" => regular_user.last_name,
            "team" => "Infrastructure",
            "title" => "Site Reliability Engineer"
          }
        })

      assert redirected_to(conn) == ~p"/#{organization.slug}/users/#{regular_user.id}"

      updated = Accounts.get_user!(regular_user.id)
      assert updated.team == "Infrastructure"
      assert updated.title == "Site Reliability Engineer"
    end

    test "admin edit form GET renders with title and team fields", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      regular_user = user_for_organization_fixture(organization)

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      conn = get(conn, ~p"/#{organization.slug}/users/#{regular_user.id}/edit")

      body = html_response(conn, 200)
      assert body =~ "user_title"
      assert body =~ "user_team"
    end

    test "admin edit form shows the current primary email and its status", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      regular_user = user_for_organization_fixture(organization)

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      conn = get(conn, ~p"/#{organization.slug}/users/#{regular_user.id}/edit")

      body = html_response(conn, 200)
      # The primary email is displayed...
      assert body =~ User.get_primary_email_value(regular_user)
      # ...with its verification status...
      assert body =~ "Unverified"
      # ...but is never an editable field (the bug from #197)
      refute body =~ ~s{name="user[email]"}
      refute body =~ ~s{id="user_email"}
    end

    test "admin can update a user without sending any email param", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      regular_user = user_for_organization_fixture(organization)
      original_email = User.get_primary_email_value(regular_user)

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      conn =
        put(conn, ~p"/#{organization.slug}/users/#{regular_user.id}", %{
          "user" => %{
            "first_name" => "Updated",
            "last_name" => regular_user.last_name,
            "phone_number" => "+12125551234"
          }
        })

      assert redirected_to(conn) == ~p"/#{organization.slug}/users/#{regular_user.id}"

      updated = Accounts.get_user!(regular_user.id) |> Authify.Repo.preload(:emails, force: true)
      assert updated.phone_number == "+12125551234"
      # Primary email untouched
      assert User.get_primary_email_value(updated) == original_email
    end

    test "email params in update are ignored, not applied", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      regular_user = user_for_organization_fixture(organization)
      original_email = User.get_primary_email_value(regular_user)

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      conn =
        put(conn, ~p"/#{organization.slug}/users/#{regular_user.id}", %{
          "user" => %{
            "first_name" => regular_user.first_name,
            "last_name" => regular_user.last_name,
            "email" => unique_email("attacker-changed@example.com")
          }
        })

      assert redirected_to(conn) == ~p"/#{organization.slug}/users/#{regular_user.id}"

      updated = Accounts.get_user!(regular_user.id) |> Authify.Repo.preload(:emails, force: true)
      assert User.get_primary_email_value(updated) == original_email
    end

    test "admin can manually mark an unverified primary email as verified", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      regular_user = user_for_organization_fixture(organization)

      refute User.primary_email_verified?(regular_user)

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      conn = post(conn, ~p"/#{organization.slug}/users/#{regular_user.id}/verify_email")

      assert redirected_to(conn) == ~p"/#{organization.slug}/users/#{regular_user.id}/edit"

      updated = Accounts.get_user!(regular_user.id) |> Authify.Repo.preload(:emails, force: true)
      assert User.primary_email_verified?(updated)
    end

    test "manually verifying an already-verified primary email is a no-op", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      regular_user = user_for_organization_fixture(organization)

      {:ok, verified_email} = Accounts.verify_email(User.get_primary_email(regular_user).id)

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      conn = post(conn, ~p"/#{organization.slug}/users/#{regular_user.id}/verify_email")

      assert redirected_to(conn) == ~p"/#{organization.slug}/users/#{regular_user.id}/edit"

      updated = Accounts.get_user!(regular_user.id) |> Authify.Repo.preload(:emails, force: true)
      assert User.primary_email_verified?(updated)
      # Verification was not re-applied, so the timestamp is unchanged
      assert User.get_primary_email(updated).verified_at == verified_email.verified_at
    end

    test "edit form only offers Mark Verified for an unverified email", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      regular_user = user_for_organization_fixture(organization)

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      body =
        html_response(get(conn, ~p"/#{organization.slug}/users/#{regular_user.id}/edit"), 200)

      assert body =~ "Mark Verified"
      assert body =~ ~p"/#{organization.slug}/users/#{regular_user.id}/verify_email"

      # Once verified, the Mark Verified action disappears
      {:ok, _} = Accounts.verify_email(User.get_primary_email(regular_user).id)

      body =
        html_response(get(conn, ~p"/#{organization.slug}/users/#{regular_user.id}/edit"), 200)

      refute body =~ "Mark Verified"
      assert body =~ "Verified"
    end

    test "admin cannot verify a user from another organization", %{conn: conn} do
      organization = organization_fixture()
      other_organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      other_user = user_for_organization_fixture(other_organization)

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      conn = post(conn, ~p"/#{organization.slug}/users/#{other_user.id}/verify_email")

      assert response(conn, 404)

      updated =
        Accounts.get_user!(other_user.id) |> Authify.Repo.preload(:emails, force: true)

      refute User.primary_email_verified?(updated)
    end
  end

  describe "reset_mfa" do
    test "admin can reset MFA for a user with TOTP enabled", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      regular_user = user_for_organization_fixture(organization)

      # Enable TOTP for the user
      {:ok, secret} = Authify.MFA.setup_totp(regular_user)
      code = TOTPTestHelper.verification_code(secret)
      {:ok, regular_user, _codes} = Authify.MFA.complete_totp_setup(regular_user, code, secret)

      # Verify TOTP is enabled before reset
      assert Authify.Accounts.User.totp_enabled?(regular_user)

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      conn = post(conn, ~p"/#{organization.slug}/users/#{regular_user.id}/mfa/reset")

      assert redirected_to(conn) == ~p"/#{organization.slug}/users/#{regular_user.id}"
      assert Phoenix.Flash.get(conn.assigns.flash, :info) =~ "MFA has been reset"

      # Verify TOTP is disabled after reset
      updated_user = Authify.Accounts.get_user!(regular_user.id)
      refute Authify.Accounts.User.totp_enabled?(updated_user)
    end

    test "admin can reset MFA even when user doesn't have it enabled (no-op)", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      regular_user = user_for_organization_fixture(organization)

      # User doesn't have TOTP enabled
      refute Authify.Accounts.User.totp_enabled?(regular_user)

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      conn = post(conn, ~p"/#{organization.slug}/users/#{regular_user.id}/mfa/reset")

      assert redirected_to(conn) == ~p"/#{organization.slug}/users/#{regular_user.id}"
      # Admin reset succeeds even if MFA not enabled (it's a no-op)
      assert Phoenix.Flash.get(conn.assigns.flash, :info) =~ "MFA has been reset"
    end

    test "admin cannot reset MFA for user from different organization", %{conn: conn} do
      organization1 = organization_fixture()
      organization2 = organization_fixture()
      admin_user = admin_user_fixture(organization1)
      other_org_user = user_for_organization_fixture(organization2)

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization1.id)
        |> assign(:current_organization, organization1)
        |> assign(:current_user, admin_user)

      conn = post(conn, ~p"/#{organization1.slug}/users/#{other_org_user.id}/mfa/reset")

      assert conn.status == 404
    end

    test "global admin can reset MFA for any user", %{conn: conn} do
      # Create regular organization and user with MFA
      organization = organization_fixture()
      regular_user = user_for_organization_fixture(organization)

      # Enable TOTP for the user
      {:ok, secret} = Authify.MFA.setup_totp(regular_user)
      code = TOTPTestHelper.verification_code(secret)
      {:ok, regular_user, _codes} = Authify.MFA.complete_totp_setup(regular_user, code, secret)

      # Create global organization and admin
      global_org =
        Accounts.get_organization_by_slug("authify-global") ||
          elem(Accounts.create_organization(%{name: "Global", slug: "authify-global"}), 1)

      global_admin_attrs = %{
        "first_name" => "Global",
        "last_name" => "Admin",
        "username" => unique_username("globaladmin"),
        "emails" => [
          %{"value" => unique_email("globaladmin@test.com"), "type" => "work", "primary" => true}
        ],
        "password" => "SecureP@ssw0rd!",
        "password_confirmation" => "SecureP@ssw0rd!"
      }

      {:ok, global_admin} =
        Accounts.create_user_with_role(global_admin_attrs, global_org.id, "admin")

      conn =
        conn
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(global_admin)
        |> put_session(:current_organization_id, global_org.id)
        |> assign(:current_organization, global_org)
        |> assign(:current_user, global_admin)

      conn = post(conn, ~p"/#{global_org.slug}/users/#{regular_user.id}/mfa/reset")

      assert redirected_to(conn) == ~p"/#{global_org.slug}/users/#{regular_user.id}"
      assert Phoenix.Flash.get(conn.assigns.flash, :info) =~ "MFA has been reset"

      # Verify TOTP is disabled after reset
      updated_user = Authify.Accounts.get_user!(regular_user.id)
      refute Authify.Accounts.User.totp_enabled?(updated_user)
    end
  end

  describe "privilege escalation guards" do
    defp sign_in_admin(conn, admin_user, organization) do
      conn
      |> Plug.Test.init_test_session(%{})
      |> Guardian.Plug.sign_in(admin_user)
      |> put_session(:current_organization_id, organization.id)
      |> assign(:current_organization, organization)
      |> assign(:current_user, admin_user)
    end

    defp global_org do
      Accounts.get_organization_by_slug("authify-global")
    end

    test "org admin cannot promote a user to global admin from a non-global organization", %{
      conn: conn
    } do
      organization = organization_fixture()
      other_organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      target_user = user_for_organization_fixture(other_organization)

      conn =
        conn
        |> sign_in_admin(admin_user, organization)
        |> patch(~p"/#{organization.slug}/users/#{target_user.id}/promote_global")

      assert redirected_to(conn) == ~p"/#{organization.slug}/users"
      assert Phoenix.Flash.get(conn.assigns.flash, :error) =~ "Access denied"

      # The target was not promoted and was not moved across tenants
      updated_target = Accounts.get_user!(target_user.id)
      assert updated_target.role == "user"
      assert updated_target.organization_id == other_organization.id
      assert updated_target.active
    end

    test "org admin cannot demote a global admin from a non-global organization", %{
      conn: conn
    } do
      organization = organization_fixture()
      global = global_org()
      admin_user = admin_user_fixture(organization)
      global_admin = admin_user_fixture(global)

      conn =
        conn
        |> sign_in_admin(admin_user, organization)
        |> patch(~p"/#{organization.slug}/users/#{global_admin.id}/demote_global")

      assert redirected_to(conn) == ~p"/#{organization.slug}/users"
      assert Phoenix.Flash.get(conn.assigns.flash, :error) =~ "Access denied"

      # The global admin was neither demoted nor disabled
      updated_target = Accounts.get_user!(global_admin.id)
      assert updated_target.role == "admin"
      assert updated_target.active
    end

    test "global admin can promote a user within the global organization", %{conn: conn} do
      global = global_org()
      global_admin = admin_user_fixture(global)
      target_user = user_for_organization_fixture(global)

      conn =
        conn
        |> sign_in_admin(global_admin, global)
        |> patch(~p"/#{global.slug}/users/#{target_user.id}/promote_global")

      assert redirected_to(conn) == ~p"/#{global.slug}/users/#{target_user.id}"
      assert Phoenix.Flash.get(conn.assigns.flash, :info) =~ "promoted to global admin"

      assert Accounts.get_user!(target_user.id).role == "admin"
    end

    test "global admin cannot demote themselves", %{conn: conn} do
      global = global_org()
      global_admin = admin_user_fixture(global)

      conn =
        conn
        |> sign_in_admin(global_admin, global)
        |> patch(~p"/#{global.slug}/users/#{global_admin.id}/demote_global")

      assert redirected_to(conn) == ~p"/#{global.slug}/users/#{global_admin.id}"
      assert Phoenix.Flash.get(conn.assigns.flash, :error) =~ "cannot demote yourself"

      updated_admin = Accounts.get_user!(global_admin.id)
      assert updated_admin.role == "admin"
      assert updated_admin.active
    end

    test "update_role returns 404 for a user from another organization", %{conn: conn} do
      organization = organization_fixture()
      other_organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      target_user = user_for_organization_fixture(other_organization)

      conn =
        conn
        |> sign_in_admin(admin_user, organization)
        |> patch(~p"/#{organization.slug}/users/#{target_user.id}/role/admin")

      assert conn.status == 404

      # The target's role is untouched
      assert Accounts.get_user!(target_user.id).role == "user"
    end

    test "admin can update a role within their organization", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      target_user = user_for_organization_fixture(organization)

      conn =
        conn
        |> sign_in_admin(admin_user, organization)
        |> patch(~p"/#{organization.slug}/users/#{target_user.id}/role/admin")

      assert redirected_to(conn) == ~p"/#{organization.slug}/users/#{target_user.id}"
      assert Phoenix.Flash.get(conn.assigns.flash, :info) =~ "role updated to admin"

      assert Accounts.get_user!(target_user.id).role == "admin"
    end

    test "admin cannot demote themselves from admin privileges", %{conn: conn} do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)

      conn =
        conn
        |> sign_in_admin(admin_user, organization)
        |> patch(~p"/#{organization.slug}/users/#{admin_user.id}/role/user")

      assert redirected_to(conn) == ~p"/#{organization.slug}/users/#{admin_user.id}"
      assert Phoenix.Flash.get(conn.assigns.flash, :error) =~ "cannot demote yourself"

      assert Accounts.get_user!(admin_user.id).role == "admin"
    end

    test "disable_user returns 404 for a user from another organization", %{conn: conn} do
      organization = organization_fixture()
      other_organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      target_user = user_for_organization_fixture(other_organization)

      conn =
        conn
        |> sign_in_admin(admin_user, organization)
        |> patch(~p"/#{organization.slug}/users/#{target_user.id}/disable")

      assert conn.status == 404

      # The target is untouched
      updated_target = Accounts.get_user!(target_user.id)
      assert updated_target.active
      assert updated_target.organization_id == other_organization.id
    end

    test "force_password_reset returns 404 for a user from another organization", %{
      conn: conn
    } do
      organization = organization_fixture()
      other_organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      target_user = user_for_organization_fixture(other_organization)

      conn =
        conn
        |> sign_in_admin(admin_user, organization)
        |> post(~p"/#{organization.slug}/users/#{target_user.id}/reset_password")

      assert conn.status == 404

      # The target was not flagged
      refute Accounts.get_user!(target_user.id).password_reset_required
    end

    test "update ignores privileged fields but applies profile fields", %{conn: conn} do
      organization = organization_fixture()
      other_organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      target_user = user_for_organization_fixture(organization)

      conn =
        conn
        |> sign_in_admin(admin_user, organization)
        |> put(~p"/#{organization.slug}/users/#{target_user.id}",
          user: %{
            "first_name" => "Renamed",
            "role" => "admin",
            "organization_id" => other_organization.id,
            "active" => false,
            "password_reset_required" => true
          }
        )

      assert redirected_to(conn) == ~p"/#{organization.slug}/users/#{target_user.id}"
      assert Phoenix.Flash.get(conn.assigns.flash, :info) =~ "updated successfully"

      updated_target = Accounts.get_user!(target_user.id)
      assert updated_target.first_name == "Renamed"
      assert updated_target.role == "user"
      assert updated_target.organization_id == organization.id
      assert updated_target.active
      refute updated_target.password_reset_required
    end

    test "edit returns 404 for a user from another organization", %{conn: conn} do
      organization = organization_fixture()
      other_organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      target_user = user_for_organization_fixture(other_organization)

      conn =
        conn
        |> sign_in_admin(admin_user, organization)
        |> get(~p"/#{organization.slug}/users/#{target_user.id}/edit")

      assert conn.status == 404
    end

    test "update returns 404 for a user from another organization", %{conn: conn} do
      organization = organization_fixture()
      other_organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      target_user = user_for_organization_fixture(other_organization)

      conn =
        conn
        |> sign_in_admin(admin_user, organization)
        |> put(~p"/#{organization.slug}/users/#{target_user.id}",
          user: %{"first_name" => "Cross Tenant"}
        )

      assert conn.status == 404

      # The target was not modified
      assert Accounts.get_user!(target_user.id).first_name != "Cross Tenant"
    end

    test "update_custom_attributes returns 404 for a user from another organization", %{
      conn: conn
    } do
      organization = organization_fixture()
      other_organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      target_user = user_for_organization_fixture(other_organization)

      conn =
        conn
        |> sign_in_admin(admin_user, organization)
        |> patch(~p"/#{organization.slug}/users/#{target_user.id}/custom-attributes",
          custom_attribute: %{"anything" => "value"}
        )

      assert conn.status == 404
    end

    test "user creation ignores a requested account status but honors the explicit role", %{
      conn: conn
    } do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)

      user_params = %{
        "first_name" => "Status",
        "last_name" => "Test",
        "email" => "status-#{System.unique_integer([:positive])}@example.com",
        "password" => "SecureP@ssw0rd!",
        "password_confirmation" => "SecureP@ssw0rd!",
        "role" => "admin",
        "active" => false
      }

      conn =
        conn
        |> sign_in_admin(admin_user, organization)
        |> post(~p"/#{organization.slug}/users", user: user_params)

      assert %{id: id} = redirected_params(conn)

      created_user = Accounts.get_user!(id)

      # Account status is not a creation attribute; the explicit role is
      assert created_user.active
      assert created_user.role == "admin"
    end
  end
end
