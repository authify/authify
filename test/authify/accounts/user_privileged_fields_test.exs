defmodule Authify.Accounts.UserPrivilegedFieldsTest do
  @moduledoc """
  Privileged user fields (organization placement, role, account status, and
  the forced password-reset flag) must never be mass-assigned through the
  generic update path. They are only set by explicit, authorized code paths.
  """

  use Authify.DataCase, async: true

  alias Authify.Accounts
  alias Authify.Accounts.User
  import Authify.AccountsFixtures

  describe "generic update_user/2 ignores privileged fields" do
    setup do
      organization = organization_fixture()
      other_organization = organization_fixture()
      user = user_for_organization_fixture(organization)

      %{organization: organization, other_organization: other_organization, user: user}
    end

    test "cannot escalate role through update_user", %{user: user} do
      assert {:ok, updated} = Accounts.update_user(user, %{"role" => "admin"})

      assert updated.role == "user"
      assert Accounts.get_user!(user.id).role == "user"
    end

    test "cannot move a user between organizations through update_user", %{
      user: user,
      other_organization: other_organization
    } do
      assert {:ok, updated} =
               Accounts.update_user(user, %{"organization_id" => other_organization.id})

      assert updated.organization_id == user.organization_id

      assert Accounts.get_user!(user.id).organization_id == user.organization_id
    end

    test "organization_id is immutable on update", %{user: user, other_organization: other} do
      changeset = User.changeset(user, %{"organization_id" => other.id})

      refute :organization_id in Map.keys(changeset.changes)
    end

    test "cannot disable or enable an account through update_user", %{user: user} do
      assert {:ok, updated} = Accounts.update_user(user, %{"active" => false})
      assert updated.active == true

      assert {:ok, updated} = Accounts.update_user(user, %{"active" => true})
      assert updated.active == true
    end

    test "cannot set the password reset flag through update_user", %{user: user} do
      assert {:ok, updated} =
               Accounts.update_user(user, %{"password_reset_required" => true})

      assert updated.password_reset_required == false
    end

    test "still updates ordinary profile fields", %{user: user} do
      assert {:ok, updated} =
               Accounts.update_user(user, %{
                 "first_name" => "Privileged",
                 "team" => "Platform",
                 "title" => "Engineer"
               })

      assert updated.first_name == "Privileged"
      assert updated.team == "Platform"
      assert updated.title == "Engineer"
    end
  end

  describe "generic changeset never casts privileged fields" do
    setup do
      %{user: user_for_organization_fixture(organization_fixture())}
    end

    test "User.changeset/3 rejects privileged attributes", %{user: user} do
      changeset =
        User.changeset(user, %{
          "organization_id" => 999_999,
          "role" => "admin",
          "active" => false,
          "password_reset_required" => true
        })

      changes = Map.keys(changeset.changes)

      refute :organization_id in changes
      refute :role in changes
      refute :active in changes
      refute :password_reset_required in changes
    end

    test "registration_changeset/3 does not cast privileged attributes" do
      changeset =
        User.registration_changeset(
          %User{},
          %{
            "username" => "reguser1",
            "role" => "admin",
            "organization_id" => 123,
            "active" => false,
            "password" => "SecureP@ssw0rd!",
            "password_confirmation" => "SecureP@ssw0rd!",
            "emails" => [
              %{"value" => "reguser1@example.com", "type" => "work", "primary" => true}
            ]
          }
        )

      changes = Map.keys(changeset.changes)

      refute :role in changes
      refute :organization_id in changes
      refute :active in changes
    end
  end

  describe "explicit authorized paths still work" do
    setup do
      organization = organization_fixture()
      %{organization: organization, user: user_for_organization_fixture(organization)}
    end

    test "update_user_role/2 changes the role", %{organization: organization} do
      user = user_for_organization_fixture(organization)

      assert {:ok, updated} = Accounts.update_user_role(user, "admin")
      assert updated.role == "admin"

      assert {:ok, updated} = Accounts.update_user_role(updated, "user")
      assert updated.role == "user"
    end

    test "update_user_role/2 validates the role", %{user: user} do
      assert {:error, changeset} = Accounts.update_user_role(user, "super_admin")
      assert changeset.errors[:role]
    end

    test "disable_user/1 and enable_user/1 toggle the account status", %{user: user} do
      assert {:ok, disabled} = Accounts.disable_user(user)
      refute disabled.active

      assert {:ok, enabled} = Accounts.enable_user(disabled)
      assert enabled.active
    end

    test "create_user_with_role/3 still places the user with the given role", %{
      organization: organization
    } do
      assert {:ok, user} =
               Accounts.create_user_with_role(
                 %{
                   "first_name" => "Created",
                   "email" => "created-role@example.com",
                   "password" => "SecureP@ssw0rd!",
                   "password_confirmation" => "SecureP@ssw0rd!"
                 },
                 organization.id,
                 "admin"
               )

      assert user.organization_id == organization.id
      assert user.role == "admin"
      assert user.active
    end

    test "creation ignores a requested account status", %{organization: organization} do
      # Account status is not a creation attribute; use disable_user/1 after
      # creation.
      assert {:ok, user} =
               Accounts.create_user_with_role(
                 %{
                   "first_name" => "Created",
                   "email" => "created-status@example.com",
                   "active" => false,
                   "password" => "SecureP@ssw0rd!",
                   "password_confirmation" => "SecureP@ssw0rd!"
                 },
                 organization.id,
                 "user"
               )

      assert user.active

      assert {:ok, disabled} = Accounts.disable_user(user)
      refute disabled.active
    end

    test "force_password_reset/1 still sets the flag", %{user: user} do
      assert {:ok, updated} = Accounts.force_password_reset(user)
      assert updated.password_reset_required
    end
  end
end
