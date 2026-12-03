defmodule AuthifyWeb.CustomAttributesControllerTest do
  use AuthifyWeb.ConnCase, async: true

  import Authify.AccountsFixtures

  alias Authify.Accounts

  describe "custom attributes index" do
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
      conn = get(conn, ~p"/#{organization.slug}/settings/custom-attributes")

      assert html_response(conn, 200) =~ "No Custom Attributes Yet"
    end

    test "lists existing definitions", %{
      conn: conn,
      admin_user: admin_user,
      organization: organization
    } do
      {:ok, _} =
        Accounts.create_custom_attribute(organization.id, %{
          "name" => "employee_id",
          "type" => "string",
          "description" => "Employee identifier"
        })

      conn = log_in_user(conn, admin_user)
      conn = get(conn, ~p"/#{organization.slug}/settings/custom-attributes")

      assert html_response(conn, 200) =~ "employee_id"
      assert html_response(conn, 200) =~ "Employee identifier"
    end

    test "shows the claim scope badge for scope-configured definitions", %{
      conn: conn,
      admin_user: admin_user,
      organization: organization
    } do
      {:ok, _} =
        Accounts.create_custom_scope(organization.id, %{"name" => "employee_extended_info"})

      {:ok, _} =
        Accounts.create_custom_attribute(organization.id, %{
          "name" => "employee_id",
          "type" => "string",
          "claim_scope" => "employee_extended_info"
        })

      conn = log_in_user(conn, admin_user)
      conn = get(conn, ~p"/#{organization.slug}/settings/custom-attributes")

      assert html_response(conn, 200) =~ "OIDC claim: employee_extended_info"
    end

    test "regular users cannot access the page", %{organization: organization} do
      regular_user = user_fixture(organization: organization, role: "user")

      conn =
        build_conn()
        |> log_in_user(regular_user)

      conn = get(conn, ~p"/#{organization.slug}/settings/custom-attributes")

      assert redirected_to(conn) == "/#{organization.slug}/dashboard"
    end
  end

  describe "custom attributes create" do
    setup do
      organization = organization_fixture()
      admin_user = user_fixture(organization: organization, role: "admin")

      %{organization: organization, admin_user: admin_user}
    end

    test "creates a custom attribute", %{
      conn: conn,
      admin_user: admin_user,
      organization: organization
    } do
      {:ok, _} =
        Accounts.create_custom_scope(organization.id, %{"name" => "employee_extended_info"})

      conn = log_in_user(conn, admin_user)

      conn =
        post(conn, ~p"/#{organization.slug}/settings/custom-attributes", %{
          "custom_attribute" => %{
            "name" => "employee_id",
            "type" => "string",
            "description" => "Employee identifier",
            "claim_scope" => "employee_extended_info"
          }
        })

      assert redirected_to(conn) == ~p"/#{organization.slug}/settings/custom-attributes"

      assert [definition] = Accounts.list_custom_attributes(organization.id)
      assert definition.name == "employee_id"
      assert definition.type == "string"
      assert definition.claim_scope == "employee_extended_info"
    end

    test "re-renders the form with an error on an invalid claim scope", %{
      conn: conn,
      admin_user: admin_user,
      organization: organization
    } do
      conn = log_in_user(conn, admin_user)

      conn =
        post(conn, ~p"/#{organization.slug}/settings/custom-attributes", %{
          "custom_attribute" => %{
            "name" => "employee_id",
            "type" => "string",
            "claim_scope" => "Invalid Scope!"
          }
        })

      assert html_response(conn, 200) =~ "New Custom Attribute"
      assert html_response(conn, 200) =~ "lowercase letters, numbers, or underscores"
    end

    test "re-renders the form with errors on invalid input", %{
      conn: conn,
      admin_user: admin_user,
      organization: organization
    } do
      conn = log_in_user(conn, admin_user)

      conn =
        post(conn, ~p"/#{organization.slug}/settings/custom-attributes", %{
          "custom_attribute" => %{
            "name" => "Invalid Name",
            "type" => "string"
          }
        })

      assert html_response(conn, 200) =~ "New Custom Attribute"
      assert html_response(conn, 200) =~ "must start with a lowercase letter"
    end
  end

  describe "custom attributes update" do
    setup do
      organization = organization_fixture()
      admin_user = user_fixture(organization: organization, role: "admin")

      {:ok, definition} =
        Accounts.create_custom_attribute(organization.id, %{
          "name" => "employee_id",
          "type" => "string"
        })

      %{organization: organization, admin_user: admin_user, definition: definition}
    end

    test "updates a custom attribute", %{
      conn: conn,
      admin_user: admin_user,
      organization: organization,
      definition: definition
    } do
      conn = log_in_user(conn, admin_user)

      conn =
        patch(conn, ~p"/#{organization.slug}/settings/custom-attributes/#{definition.id}", %{
          "custom_attribute" => %{
            "name" => "employee_id",
            "type" => "integer",
            "description" => "Employee identifier (numeric)",
            "required" => "true",
            "claim_scope" => "profile"
          }
        })

      assert redirected_to(conn) == ~p"/#{organization.slug}/settings/custom-attributes"

      updated = Accounts.get_custom_attribute!(definition.id, organization.id)
      assert updated.type == "integer"
      assert updated.description == "Employee identifier (numeric)"
      assert updated.required == true
      assert updated.claim_scope == "profile"
    end
  end

  describe "custom attributes delete" do
    setup do
      organization = organization_fixture()
      admin_user = user_fixture(organization: organization, role: "admin")

      {:ok, definition} =
        Accounts.create_custom_attribute(organization.id, %{
          "name" => "employee_id",
          "type" => "string"
        })

      %{organization: organization, admin_user: admin_user, definition: definition}
    end

    test "deletes a custom attribute", %{
      conn: conn,
      admin_user: admin_user,
      organization: organization,
      definition: definition
    } do
      conn = log_in_user(conn, admin_user)

      conn =
        delete(conn, ~p"/#{organization.slug}/settings/custom-attributes/#{definition.id}")

      assert redirected_to(conn) == ~p"/#{organization.slug}/settings/custom-attributes"

      assert Accounts.list_custom_attributes(organization.id) == []
    end
  end
end
