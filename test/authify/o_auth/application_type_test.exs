defmodule Authify.OAuth.ApplicationTypeTest do
  use Authify.DataCase, async: true

  import Authify.AccountsFixtures
  import Authify.OAuthFixtures

  alias Authify.OAuth
  alias Authify.OAuth.Application

  describe "application types" do
    setup do
      organization = organization_fixture()
      %{organization: organization}
    end

    test "creates oauth2_app with valid attributes", %{organization: organization} do
      attrs = %{
        name: "Test OAuth App",
        description: "A test OAuth application",
        redirect_uris: "https://example.com/callback",
        scopes: "openid profile email",
        application_type: "oauth2_app",
        organization_id: organization.id
      }

      assert {:ok, application} = OAuth.create_application(attrs)
      assert application.application_type == "oauth2_app"
      assert application.name == "Test OAuth App"
      assert Application.scopes_list(application) == ["openid", "profile", "email"]
      assert application.redirect_uris == "https://example.com/callback"
      assert application.client_id
      assert application.client_secret
    end

    test "creates management_api_app with valid attributes", %{organization: organization} do
      attrs = %{
        name: "Test Management API Client",
        description: "A test Management API client",
        redirect_uris: "",
        scopes: "management_app:read users:read",
        application_type: "management_api_app",
        organization_id: organization.id
      }

      assert {:ok, application} = OAuth.create_application(attrs)
      assert application.application_type == "management_api_app"
      assert application.name == "Test Management API Client"
      assert Application.scopes_list(application) == ["management_app:read", "users:read"]
      assert application.redirect_uris == ""
      assert application.client_id
      assert application.client_secret
    end

    test "management_api_app doesn't require redirect_uris", %{organization: organization} do
      attrs = %{
        name: "Test Management API Client",
        scopes: "management_app:read",
        application_type: "management_api_app",
        organization_id: organization.id
      }

      assert {:ok, application} = OAuth.create_application(attrs)
      assert application.application_type == "management_api_app"
      assert application.redirect_uris == ""
    end

    test "oauth2_app requires redirect_uris", %{organization: organization} do
      attrs = %{
        name: "Test OAuth App",
        scopes: "openid profile",
        application_type: "oauth2_app",
        organization_id: organization.id
      }

      assert {:error, changeset} = OAuth.create_application(attrs)
      assert "can't be blank" in errors_on(changeset).redirect_uris
    end

    test "validates management API scopes for management_api_app", %{organization: organization} do
      attrs = %{
        name: "Test Management API Client",
        scopes: "invalid:scope openid",
        application_type: "management_api_app",
        organization_id: organization.id
      }

      assert {:error, changeset} = OAuth.create_application(attrs)
      assert "contains invalid scopes: invalid:scope, openid" in errors_on(changeset).scopes
    end

    test "validates OAuth scopes for oauth2_app", %{organization: organization} do
      attrs = %{
        name: "Test OAuth App",
        redirect_uris: "https://example.com/callback",
        scopes: "management_app:read users:read",
        application_type: "oauth2_app",
        organization_id: organization.id
      }

      # OAuth apps can have management scopes too, so this should work
      assert {:ok, application} = OAuth.create_application(attrs)
      assert Application.scopes_list(application) == ["management_app:read", "users:read"]
    end

    test "defaults to oauth2_app when application_type not specified", %{
      organization: organization
    } do
      attrs = %{
        name: "Test Application",
        redirect_uris: "https://example.com/callback",
        scopes: "openid profile",
        organization_id: organization.id
      }

      assert {:ok, application} = OAuth.create_application(attrs)
      assert application.application_type == "oauth2_app"
    end

    test "rejects invalid application_type", %{organization: organization} do
      attrs = %{
        name: "Test Application",
        redirect_uris: "https://example.com/callback",
        application_type: "invalid_type",
        organization_id: organization.id
      }

      assert {:error, changeset} = OAuth.create_application(attrs)
      assert "is invalid" in errors_on(changeset).application_type
    end

    test "oauth2_app accepts org-defined custom scopes", %{organization: organization} do
      assert {:ok, _} =
               Authify.Accounts.create_custom_scope(organization.id, %{
                 "name" => "employee_extended_info"
               })

      attrs = %{
        name: "Test OAuth App",
        redirect_uris: "https://example.com/callback",
        scopes: "openid employee_extended_info",
        application_type: "oauth2_app",
        organization_id: organization.id
      }

      assert {:ok, application} = OAuth.create_application(attrs)
      assert Application.scopes_list(application) == ["openid", "employee_extended_info"]
    end

    test "oauth2_app rejects unknown custom scopes", %{organization: organization} do
      attrs = %{
        name: "Test OAuth App",
        redirect_uris: "https://example.com/callback",
        scopes: "openid unknown_custom_scope",
        application_type: "oauth2_app",
        organization_id: organization.id
      }

      assert {:error, changeset} = OAuth.create_application(attrs)
      assert "contains invalid scopes: unknown_custom_scope" in errors_on(changeset).scopes
    end

    test "management_api_app rejects org-defined custom scopes", %{organization: organization} do
      assert {:ok, _} =
               Authify.Accounts.create_custom_scope(organization.id, %{
                 "name" => "employee_extended_info"
               })

      attrs = %{
        name: "Test Management API Client",
        redirect_uris: "",
        scopes: "management_app:read employee_extended_info",
        application_type: "management_api_app",
        organization_id: organization.id
      }

      assert {:error, changeset} = OAuth.create_application(attrs)
      assert "contains invalid scopes: employee_extended_info" in errors_on(changeset).scopes
    end

    test "oauth2_app update accepts org-defined custom scopes", %{organization: organization} do
      assert {:ok, _} =
               Authify.Accounts.create_custom_scope(organization.id, %{
                 "name" => "employee_extended_info"
               })

      application =
        application_fixture(organization: organization, scopes: "openid profile")

      assert {:ok, updated} =
               OAuth.update_application(application, %{
                 "name" => application.name,
                 "redirect_uris" => application.redirect_uris,
                 "scopes" => "openid employee_extended_info"
               })

      assert Application.scopes_list(updated) == ["openid", "employee_extended_info"]
    end
  end

  describe "homepage_url validation" do
    setup do
      organization = organization_fixture()
      %{organization: organization}
    end

    test "accepts valid homepage_url", %{organization: organization} do
      attrs = %{
        name: "Test App",
        redirect_uris: "https://example.com/callback",
        homepage_url: "https://example.com",
        organization_id: organization.id
      }

      assert {:ok, application} = OAuth.create_application(attrs)
      assert application.homepage_url == "https://example.com"
    end

    test "accepts nil homepage_url", %{organization: organization} do
      attrs = %{
        name: "Test App",
        redirect_uris: "https://example.com/callback",
        organization_id: organization.id
      }

      assert {:ok, application} = OAuth.create_application(attrs)
      assert is_nil(application.homepage_url)
    end

    test "accepts empty string homepage_url (converts to nil)", %{organization: organization} do
      attrs = %{
        name: "Test App",
        redirect_uris: "https://example.com/callback",
        homepage_url: "",
        organization_id: organization.id
      }

      assert {:ok, application} = OAuth.create_application(attrs)
      # Empty strings are converted to nil by Ecto
      assert is_nil(application.homepage_url)
    end

    test "rejects invalid homepage_url", %{organization: organization} do
      attrs = %{
        name: "Test App",
        redirect_uris: "https://example.com/callback",
        homepage_url: "not-a-valid-url",
        organization_id: organization.id
      }

      assert {:error, changeset} = OAuth.create_application(attrs)
      assert "must be a valid HTTP or HTTPS URL" in errors_on(changeset).homepage_url
    end

    test "allows homepage_url with path", %{organization: organization} do
      attrs = %{
        name: "Test App",
        redirect_uris: "https://example.com/callback",
        homepage_url: "https://example.com/auth/authify",
        organization_id: organization.id
      }

      assert {:ok, application} = OAuth.create_application(attrs)
      assert application.homepage_url == "https://example.com/auth/authify"
    end
  end

  describe "fixtures" do
    test "application_fixture creates oauth2_app by default" do
      application = application_fixture()
      assert application.application_type == "oauth2_app"
      assert application.redirect_uris != ""
      assert "openid" in Application.scopes_list(application)
    end

    test "management_api_application_fixture creates management_api_app" do
      application = management_api_application_fixture()
      assert application.application_type == "management_api_app"
      assert application.redirect_uris == ""

      assert Enum.any?(
               Application.scopes_list(application),
               &String.starts_with?(&1, "management_app:")
             )
    end
  end

  describe "scopes_list/1" do
    test "raises when the :scopes association is not loaded" do
      application = %Application{id: 123, application_type: "management_api_app"}

      assert_raise ArgumentError, ~r/:scopes association is not loaded/, fn ->
        Application.scopes_list(application)
      end
    end

    test "returns the loaded scopes for a management_api_app" do
      application = management_api_application_fixture()

      assert Enum.sort(Application.scopes_list(application)) ==
               Enum.sort(Authify.Scopes.management_api_scopes())
    end

    test "returns the loaded scopes for an oauth2_app" do
      application = application_fixture()

      assert Enum.sort(Application.scopes_list(application)) ==
               Enum.sort(["openid", "profile", "email"])
    end
  end
end
