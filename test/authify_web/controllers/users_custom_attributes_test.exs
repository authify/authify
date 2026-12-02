defmodule AuthifyWeb.UsersCustomAttributesTest do
  use AuthifyWeb.ConnCase, async: true

  import Authify.AccountsFixtures

  alias Authify.Accounts
  alias Authify.Guardian

  describe "update_custom_attributes" do
    setup do
      organization = organization_fixture()
      admin_user = admin_user_fixture(organization)
      regular_user = user_for_organization_fixture(organization)

      {:ok, definition} =
        Accounts.create_custom_attribute(organization.id, %{
          "name" => "employee_id",
          "type" => "string"
        })

      conn =
        build_conn()
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(admin_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, admin_user)

      %{
        conn: conn,
        organization: organization,
        admin_user: admin_user,
        regular_user: regular_user,
        definition: definition
      }
    end

    test "admin can update a user's custom attribute values", %{
      conn: conn,
      organization: organization,
      regular_user: regular_user
    } do
      conn =
        patch(conn, ~p"/#{organization.slug}/users/#{regular_user.id}/custom-attributes", %{
          "custom_attribute" => %{"employee_id" => "E-123"}
        })

      assert redirected_to(conn) == ~p"/#{organization.slug}/users/#{regular_user.id}"

      user = Accounts.get_user!(regular_user.id)
      assert Accounts.user_custom_attribute_value(user, "employee_id") == "E-123"
    end

    test "re-renders the show page with errors on invalid values", %{
      conn: conn,
      organization: organization,
      regular_user: regular_user
    } do
      {:ok, _} =
        Accounts.create_custom_attribute(organization.id, %{
          "name" => "department_count",
          "type" => "integer"
        })

      conn =
        patch(conn, ~p"/#{organization.slug}/users/#{regular_user.id}/custom-attributes", %{
          "custom_attribute" => %{"department_count" => "not-a-number"}
        })

      assert html_response(conn, 200) =~ "Custom Attributes"
      assert html_response(conn, 200) =~ "whole number"
    end

    test "clears a stored value when the submitted value is empty", %{
      conn: conn,
      organization: organization,
      regular_user: regular_user
    } do
      assert {:ok, _} =
               Accounts.update_user_custom_attributes(regular_user, %{"employee_id" => "E-123"})

      conn =
        patch(conn, ~p"/#{organization.slug}/users/#{regular_user.id}/custom-attributes", %{
          "custom_attribute" => %{"employee_id" => ""}
        })

      assert redirected_to(conn) == ~p"/#{organization.slug}/users/#{regular_user.id}"

      user = Accounts.get_user!(regular_user.id)
      assert Accounts.user_custom_attribute_value(user, "employee_id") == nil
    end

    test "show page renders custom attributes section", %{
      conn: conn,
      organization: organization,
      regular_user: regular_user
    } do
      assert {:ok, _} =
               Accounts.update_user_custom_attributes(regular_user, %{"employee_id" => "E-123"})

      conn = get(conn, ~p"/#{organization.slug}/users/#{regular_user.id}")

      assert html_response(conn, 200) =~ "Custom Attributes"
      assert html_response(conn, 200) =~ "employee_id"
    end

    test "regular user cannot edit another user's custom attributes", %{
      organization: organization,
      admin_user: admin_user,
      regular_user: regular_user
    } do
      conn =
        build_conn()
        |> Plug.Test.init_test_session(%{})
        |> Guardian.Plug.sign_in(regular_user)
        |> put_session(:current_organization_id, organization.id)
        |> assign(:current_organization, organization)
        |> assign(:current_user, regular_user)

      conn =
        patch(conn, ~p"/#{organization.slug}/users/#{admin_user.id}/custom-attributes", %{
          "custom_attribute" => %{"employee_id" => "E-999"}
        })

      # Admin-only routes redirect non-admins to the dashboard
      assert redirected_to(conn) == ~p"/#{organization.slug}/dashboard"
    end
  end
end
