defmodule AuthifyWeb.CustomScopesControllerTest do
  use AuthifyWeb.ConnCase, async: true

  import Authify.AccountsFixtures

  alias Authify.Accounts

  describe "custom scopes index" do
    setup do
      organization = organization_fixture()
      admin_user = user_fixture(organization: organization, role: "admin")

      %{organization: organization, admin_user: admin_user}
    end

    test "renders empty state when no definitions exist", %{
      conn: conn,
      admin_user: admin_user,
      organization: organization
    } do
      conn = log_in_user(conn, admin_user)
      conn = get(conn, ~p"/#{organization.slug}/settings/custom-scopes")

      assert html_response(conn, 200) =~ "No Custom Scopes Yet"
    end

    test "lists existing definitions", %{
      conn: conn,
      admin_user: admin_user,
      organization: organization
    } do
      {:ok, _} =
        Accounts.create_custom_scope(organization.id, %{
          "name" => "employee_extended_info",
          "description" => "Extended employee information"
        })

      conn = log_in_user(conn, admin_user)
      conn = get(conn, ~p"/#{organization.slug}/settings/custom-scopes")

      assert html_response(conn, 200) =~ "employee_extended_info"
      assert html_response(conn, 200) =~ "Extended employee information"
    end

    test "regular users cannot access the page", %{organization: organization} do
      regular_user = user_fixture(organization: organization, role: "user")

      conn =
        build_conn()
        |> log_in_user(regular_user)

      conn = get(conn, ~p"/#{organization.slug}/settings/custom-scopes")

      assert redirected_to(conn) == "/#{organization.slug}/dashboard"
    end
  end

  describe "custom scopes create" do
    setup do
      organization = organization_fixture()
      admin_user = user_fixture(organization: organization, role: "admin")

      %{organization: organization, admin_user: admin_user}
    end

    test "creates a custom scope", %{
      conn: conn,
      admin_user: admin_user,
      organization: organization
    } do
      conn = log_in_user(conn, admin_user)

      conn =
        post(conn, ~p"/#{organization.slug}/settings/custom-scopes", %{
          "custom_scope" => %{
            "name" => "employee_extended_info",
            "description" => "Extended employee information"
          }
        })

      assert redirected_to(conn) == ~p"/#{organization.slug}/settings/custom-scopes"

      assert [definition] = Accounts.list_custom_scopes(organization.id)
      assert definition.name == "employee_extended_info"
      assert definition.description == "Extended employee information"
    end

    test "re-renders the form with an error on an invalid name", %{
      conn: conn,
      admin_user: admin_user,
      organization: organization
    } do
      conn = log_in_user(conn, admin_user)

      conn =
        post(conn, ~p"/#{organization.slug}/settings/custom-scopes", %{
          "custom_scope" => %{
            "name" => "Invalid Name!"
          }
        })

      assert html_response(conn, 200) =~ "New Custom Scope"
      assert html_response(conn, 200) =~ "lowercase letters, numbers, or underscores"
    end

    test "re-renders the form with an error when the name is a built-in scope", %{
      conn: conn,
      admin_user: admin_user,
      organization: organization
    } do
      conn = log_in_user(conn, admin_user)

      conn =
        post(conn, ~p"/#{organization.slug}/settings/custom-scopes", %{
          "custom_scope" => %{
            "name" => "profile"
          }
        })

      assert html_response(conn, 200) =~ "New Custom Scope"
      assert html_response(conn, 200) =~ "is reserved by a built-in scope"
    end
  end

  describe "custom scopes update" do
    setup do
      organization = organization_fixture()
      admin_user = user_fixture(organization: organization, role: "admin")

      {:ok, definition} =
        Accounts.create_custom_scope(organization.id, %{
          "name" => "employee_extended_info",
          "description" => "Original description"
        })

      %{organization: organization, admin_user: admin_user, definition: definition}
    end

    test "updates a custom scope", %{
      conn: conn,
      admin_user: admin_user,
      organization: organization,
      definition: definition
    } do
      conn = log_in_user(conn, admin_user)

      conn =
        patch(conn, ~p"/#{organization.slug}/settings/custom-scopes/#{definition.id}", %{
          "custom_scope" => %{
            "name" => "employee_extended_info",
            "description" => "Updated description"
          }
        })

      assert redirected_to(conn) == ~p"/#{organization.slug}/settings/custom-scopes"

      updated = Accounts.get_custom_scope!(definition.id, organization.id)
      assert updated.description == "Updated description"
    end
  end

  describe "custom scopes delete" do
    setup do
      organization = organization_fixture()
      admin_user = user_fixture(organization: organization, role: "admin")

      {:ok, definition} =
        Accounts.create_custom_scope(organization.id, %{
          "name" => "employee_extended_info"
        })

      %{organization: organization, admin_user: admin_user, definition: definition}
    end

    test "deletes a custom scope", %{
      conn: conn,
      admin_user: admin_user,
      organization: organization,
      definition: definition
    } do
      conn = log_in_user(conn, admin_user)

      conn =
        delete(conn, ~p"/#{organization.slug}/settings/custom-scopes/#{definition.id}")

      assert redirected_to(conn) == ~p"/#{organization.slug}/settings/custom-scopes"
      assert Accounts.list_custom_scopes(organization.id) == []
    end
  end
end
