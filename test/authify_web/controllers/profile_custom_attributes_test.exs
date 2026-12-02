defmodule AuthifyWeb.ProfileCustomAttributesTest do
  use AuthifyWeb.ConnCase, async: true

  import Authify.AccountsFixtures

  alias Authify.Accounts

  describe "self-service custom attributes" do
    setup do
      organization = organization_fixture()
      user = user_for_organization_fixture(organization)

      {:ok, self_service_def} =
        Accounts.create_custom_attribute(organization.id, %{
          "name" => "favorite_color",
          "type" => "string",
          "self_service" => true
        })

      {:ok, admin_only_def} =
        Accounts.create_custom_attribute(organization.id, %{
          "name" => "employee_id",
          "type" => "string",
          "self_service" => false
        })

      %{
        organization: organization,
        user: user,
        self_service_def: self_service_def,
        admin_only_def: admin_only_def
      }
    end

    test "profile edit page renders self-service attributes only", %{
      conn: conn,
      user: user,
      organization: organization
    } do
      conn = log_in_user(conn, user)
      conn = get(conn, ~p"/#{organization.slug}/profile/edit")

      assert html_response(conn, 200) =~ "Custom Attributes"
      assert html_response(conn, 200) =~ "favorite_color"
      refute html_response(conn, 200) =~ "employee_id"
    end

    test "user can update their self-service custom attribute values", %{
      conn: conn,
      user: user,
      organization: organization
    } do
      conn = log_in_user(conn, user)

      conn =
        patch(conn, ~p"/#{organization.slug}/profile/custom-attributes", %{
          "custom_attribute" => %{"favorite_color" => "blue"}
        })

      assert redirected_to(conn) == ~p"/#{organization.slug}/profile"

      user = Accounts.get_user!(user.id)
      assert Accounts.user_custom_attribute_value(user, "favorite_color") == "blue"
    end

    test "non-self-service attributes are ignored", %{
      conn: conn,
      user: user,
      organization: organization
    } do
      conn = log_in_user(conn, user)

      conn =
        patch(conn, ~p"/#{organization.slug}/profile/custom-attributes", %{
          "custom_attribute" => %{"employee_id" => "E-123", "favorite_color" => "blue"}
        })

      assert redirected_to(conn) == ~p"/#{organization.slug}/profile"

      user = Accounts.get_user!(user.id)
      assert Accounts.user_custom_attribute_value(user, "employee_id") == nil
      assert Accounts.user_custom_attribute_value(user, "favorite_color") == "blue"
    end

    test "required self-service attribute missing re-renders with errors", %{
      conn: conn,
      user: user,
      organization: organization
    } do
      {:ok, _} =
        Accounts.create_custom_attribute(organization.id, %{
          "name" => "department",
          "type" => "string",
          "self_service" => true,
          "required" => true
        })

      conn = log_in_user(conn, user)

      conn =
        patch(conn, ~p"/#{organization.slug}/profile/custom-attributes", %{
          "custom_attribute" => %{"favorite_color" => "blue"}
        })

      assert html_response(conn, 200) =~ "Custom Attributes"
      assert html_response(conn, 200) =~ "department"
      assert html_response(conn, 200) =~ "required"
    end

    test "invalid value re-renders the edit page with errors", %{
      conn: conn,
      user: user,
      organization: organization
    } do
      {:ok, _} =
        Accounts.create_custom_attribute(organization.id, %{
          "name" => "department_count",
          "type" => "integer",
          "self_service" => true
        })

      conn = log_in_user(conn, user)

      conn =
        patch(conn, ~p"/#{organization.slug}/profile/custom-attributes", %{
          "custom_attribute" => %{"department_count" => "not-a-number"}
        })

      assert html_response(conn, 200) =~ "Custom Attributes"
      assert html_response(conn, 200) =~ "whole number"
    end
  end
end
