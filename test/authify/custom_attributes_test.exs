defmodule Authify.CustomAttributesTest do
  use Authify.DataCase, async: true

  alias Authify.Accounts
  alias Authify.OAuth
  alias Authify.SAML

  import Authify.AccountsFixtures
  import Authify.SAMLFixtures

  describe "custom attribute definitions" do
    test "creates a custom attribute with defaults" do
      org = organization_fixture()

      assert {:ok, attribute} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "employee_id",
                 "type" => "string",
                 "description" => "Employee identifier"
               })

      assert attribute.organization_id == org.id
      assert attribute.name == "employee_id"
      assert attribute.type == "string"
      assert attribute.required == false
      assert attribute.self_service == false
      assert attribute.claim_scope == nil
    end

    test "rejects invalid names" do
      org = organization_fixture()

      assert {:error, changeset} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "Employee ID",
                 "type" => "string"
               })

      assert "must start with a lowercase letter and contain only lowercase letters, numbers, and underscores" in errors_on(
               changeset
             ).name
    end

    test "rejects invalid types" do
      org = organization_fixture()

      assert {:error, changeset} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "employee_id",
                 "type" => "float"
               })

      assert errors_on(changeset)[:type] != nil
    end

    test "rejects invalid claim scope formats" do
      org = organization_fixture()

      for invalid_scope <- ["Employee Extended Info", "has:colon", "-leading-dash", "x"] do
        assert {:error, changeset} =
                 Accounts.create_custom_attribute(org.id, %{
                   "name" => "employee_id",
                   "type" => "string",
                   "claim_scope" => invalid_scope
                 })

        assert errors_on(changeset)[:claim_scope] != nil
      end
    end

    test "normalizes a blank claim scope to nil" do
      org = organization_fixture()

      assert {:ok, attribute} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "employee_id",
                 "type" => "string",
                 "claim_scope" => ""
               })

      assert attribute.claim_scope == nil
    end

    test "stores a valid claim scope" do
      org = organization_fixture()

      assert {:ok, _} =
               Accounts.create_custom_scope(org.id, %{"name" => "employee_extended_info"})

      assert {:ok, attribute} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "employee_id",
                 "type" => "string",
                 "claim_scope" => "employee_extended_info"
               })

      assert attribute.claim_scope == "employee_extended_info"
    end

    test "enforces uniqueness per organization" do
      org = organization_fixture()

      assert {:ok, _} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "employee_id",
                 "type" => "string"
               })

      assert {:error, changeset} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "employee_id",
                 "type" => "string"
               })

      assert errors_on(changeset)[:name] != nil
    end

    test "lists definitions scoped to the organization" do
      org = organization_fixture()
      other_org = organization_fixture()

      assert {:ok, _} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "employee_id",
                 "type" => "string"
               })

      assert {:ok, _} =
               Accounts.create_custom_attribute(other_org.id, %{
                 "name" => "employee_id",
                 "type" => "string"
               })

      definitions = Accounts.list_custom_attributes(org.id)

      assert length(definitions) == 1
      assert hd(definitions).name == "employee_id"
    end

    test "deleting a definition removes associated user values" do
      org = organization_fixture()
      user = user_for_organization_fixture(org)

      assert {:ok, definition} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "employee_id",
                 "type" => "string"
               })

      assert {:ok, _} = Accounts.update_user_custom_attributes(user, %{"employee_id" => "E-1"})
      assert Accounts.user_custom_attribute_value(user, "employee_id") == "E-1"

      assert {:ok, _} = Accounts.delete_custom_attribute(definition)
      assert Accounts.user_custom_attribute_value(user, "employee_id") == nil
    end
  end

  describe "user custom attribute values" do
    setup do
      org = organization_fixture()
      user = user_for_organization_fixture(org)

      {:ok, _} =
        Accounts.create_custom_attribute(org.id, %{"name" => "employee_id", "type" => "string"})

      {:ok, _} =
        Accounts.create_custom_attribute(org.id, %{"name" => "department", "type" => "string"})

      {:ok, _} = Accounts.create_custom_attribute(org.id, %{"name" => "age", "type" => "integer"})

      {:ok, _} =
        Accounts.create_custom_attribute(org.id, %{"name" => "is_active", "type" => "boolean"})

      {:ok, _} =
        Accounts.create_custom_attribute(org.id, %{"name" => "hire_date", "type" => "date"})

      %{org: org, user: user}
    end

    test "validates integer values", %{user: user} do
      assert {:ok, _} = Accounts.update_user_custom_attributes(user, %{"age" => "42"})
      assert Accounts.user_custom_attribute_value(user, "age") == "42"

      assert {:error, errors} =
               Accounts.update_user_custom_attributes(user, %{"age" => "not-a-number"})

      assert Enum.any?(errors, fn {name, msg} -> name == "age" and msg =~ "whole number" end)
    end

    test "validates boolean values", %{user: user} do
      assert {:ok, _} = Accounts.update_user_custom_attributes(user, %{"is_active" => "yes"})
      assert Accounts.user_custom_attribute_value(user, "is_active") == "true"

      assert {:ok, _} = Accounts.update_user_custom_attributes(user, %{"is_active" => "no"})
      assert Accounts.user_custom_attribute_value(user, "is_active") == "false"

      assert {:error, errors} =
               Accounts.update_user_custom_attributes(user, %{"is_active" => "maybe"})

      assert Enum.any?(errors, fn {name, _msg} -> name == "is_active" end)
    end

    test "validates date values", %{user: user} do
      assert {:ok, _} =
               Accounts.update_user_custom_attributes(user, %{"hire_date" => "2026-01-15"})

      assert Accounts.user_custom_attribute_value(user, "hire_date") == "2026-01-15"

      assert {:error, errors} =
               Accounts.update_user_custom_attributes(user, %{"hire_date" => "01/15/2026"})

      assert Enum.any?(errors, fn {name, _msg} -> name == "hire_date" end)
    end

    test "rejects unknown attribute names", %{user: user} do
      assert {:error, errors} =
               Accounts.update_user_custom_attributes(user, %{"nonexistent" => "x"})

      assert Enum.any?(errors, fn {name, msg} ->
               name == "nonexistent" and msg =~ "not a defined custom attribute"
             end)
    end

    test "rejects required attributes that are missing", %{org: org, user: user} do
      assert {:ok, _} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "required_attr",
                 "type" => "string",
                 "required" => true
               })

      assert {:error, errors} =
               Accounts.update_user_custom_attributes(user, %{"employee_id" => "E-1"})

      assert Enum.any?(errors, fn {name, msg} -> name == "required_attr" and msg =~ "required" end)

      assert {:ok, _} =
               Accounts.update_user_custom_attributes(user, %{"required_attr" => "value"})
    end

    test "clears a stored value when the submitted value is empty", %{user: user} do
      assert {:ok, _} = Accounts.update_user_custom_attributes(user, %{"employee_id" => "E-1"})
      assert Accounts.user_custom_attribute_value(user, "employee_id") == "E-1"

      assert {:ok, _} = Accounts.update_user_custom_attributes(user, %{"employee_id" => ""})
      assert Accounts.user_custom_attribute_value(user, "employee_id") == nil
    end

    test "lists users filtered by a custom attribute value", %{org: org, user: user} do
      assert {:ok, _} =
               Accounts.update_user_custom_attributes(user, %{"department" => "Engineering"})

      other_user = user_for_organization_fixture(org)

      assert {:ok, _} =
               Accounts.update_user_custom_attributes(other_user, %{"department" => "Sales"})

      assert [found] = Accounts.list_users_by_custom_attribute(org.id, "department", "Engin")
      assert found.id == user.id

      assert [found_other] =
               Accounts.list_users_by_custom_attribute(org.id, "department", "Sales")

      assert found_other.id == other_user.id
    end
  end

  describe "SAML emission" do
    test "emits custom attribute values into SAML attributes" do
      org = organization_fixture()
      user = user_for_organization_fixture(org)

      assert {:ok, _} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "employee_id",
                 "type" => "string"
               })

      assert {:ok, _} = Accounts.update_user_custom_attributes(user, %{"employee_id" => "E-123"})

      sp =
        service_provider_fixture(%{
          organization: org,
          attribute_mapping: Jason.encode!(%{"employee_id" => "{{employee_id}}"})
        })

      session = saml_session_fixture(%{user: user, service_provider: sp})
      assert {:ok, response} = SAML.generate_saml_response(session, sp, user)

      assert String.contains?(response, ~s(<saml2:Attribute Name="employee_id">))
      assert String.contains?(response, ~s(<saml2:AttributeValue>E-123</saml2:AttributeValue>))
    end

    test "omits custom attributes with no value" do
      org = organization_fixture()
      user = user_for_organization_fixture(org)

      assert {:ok, _} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "employee_id",
                 "type" => "string"
               })

      sp =
        service_provider_fixture(%{
          organization: org,
          attribute_mapping: Jason.encode!(%{"employee_id" => "{{employee_id}}"})
        })

      session = saml_session_fixture(%{user: user, service_provider: sp})
      assert {:ok, response} = SAML.generate_saml_response(session, sp, user)

      refute String.contains?(response, ~s(<saml2:Attribute Name="employee_id">))
    end
  end

  describe "OIDC emission" do
    test "emits custom attributes in userinfo claims when the configured scope is requested" do
      org = organization_fixture()
      user = user_for_organization_fixture(org)

      assert {:ok, _} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "employee_id",
                 "type" => "string",
                 "claim_scope" => "profile"
               })

      assert {:ok, _} = Accounts.update_user_custom_attributes(user, %{"employee_id" => "E-123"})

      claims = OAuth.generate_userinfo_claims(user, ["profile"])

      assert claims["employee_id"] == "E-123"
    end

    test "emits custom attributes under a custom scope" do
      org = organization_fixture()
      user = user_for_organization_fixture(org)

      assert {:ok, _} =
               Accounts.create_custom_scope(org.id, %{"name" => "employee_extended_info"})

      assert {:ok, _} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "employee_id",
                 "type" => "string",
                 "claim_scope" => "employee_extended_info"
               })

      assert {:ok, _} = Accounts.update_user_custom_attributes(user, %{"employee_id" => "E-123"})

      claims = OAuth.generate_userinfo_claims(user, ["employee_extended_info"])

      assert claims["employee_id"] == "E-123"
    end

    test "does not emit custom attributes without the configured scope" do
      org = organization_fixture()
      user = user_for_organization_fixture(org)

      assert {:ok, _} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "employee_id",
                 "type" => "string",
                 "claim_scope" => "profile"
               })

      assert {:ok, _} = Accounts.update_user_custom_attributes(user, %{"employee_id" => "E-123"})

      claims = OAuth.generate_userinfo_claims(user, ["email"])

      refute Map.has_key?(claims, "employee_id")
    end

    test "does not emit attributes without a claim scope" do
      org = organization_fixture()
      user = user_for_organization_fixture(org)

      assert {:ok, _} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "employee_id",
                 "type" => "string"
               })

      assert {:ok, _} = Accounts.update_user_custom_attributes(user, %{"employee_id" => "E-123"})

      claims = OAuth.generate_userinfo_claims(user, ["profile"])

      refute Map.has_key?(claims, "employee_id")
    end

    test "emits multiple scope-configured attributes for their scopes" do
      org = organization_fixture()
      user = user_for_organization_fixture(org)

      assert {:ok, _} =
               Accounts.create_custom_scope(org.id, %{"name" => "employee_extended_info"})

      assert {:ok, _} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "employee_id",
                 "type" => "string",
                 "claim_scope" => "profile"
               })

      assert {:ok, _} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "employee_notes",
                 "type" => "string",
                 "claim_scope" => "employee_extended_info"
               })

      assert {:ok, _} =
               Accounts.update_user_custom_attributes(user, %{
                 "employee_id" => "E-123",
                 "employee_notes" => "VIP"
               })

      claims = OAuth.generate_userinfo_claims(user, ["profile", "employee_extended_info"])

      assert claims["employee_id"] == "E-123"
      assert claims["employee_notes"] == "VIP"

      claims = OAuth.generate_userinfo_claims(user, ["profile"])

      assert claims["employee_id"] == "E-123"
      refute Map.has_key?(claims, "employee_notes")
    end

    test "emits multiple attributes sharing the same scope when it is requested" do
      org = organization_fixture()
      user = user_for_organization_fixture(org)

      assert {:ok, _} =
               Accounts.create_custom_scope(org.id, %{"name" => "employee_extended_info"})

      assert {:ok, _} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "employee_id",
                 "type" => "string",
                 "claim_scope" => "employee_extended_info"
               })

      assert {:ok, _} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "employee_notes",
                 "type" => "string",
                 "claim_scope" => "employee_extended_info"
               })

      assert {:ok, _} =
               Accounts.update_user_custom_attributes(user, %{
                 "employee_id" => "E-123",
                 "employee_notes" => "VIP"
               })

      claims = OAuth.generate_userinfo_claims(user, ["employee_extended_info"])

      assert claims["employee_id"] == "E-123"
      assert claims["employee_notes"] == "VIP"

      # Both attributes still emit alongside other requested scopes
      claims = OAuth.generate_userinfo_claims(user, ["profile", "employee_extended_info"])

      assert claims["employee_id"] == "E-123"
      assert claims["employee_notes"] == "VIP"

      # Without the shared scope, neither attribute is emitted
      claims = OAuth.generate_userinfo_claims(user, ["profile"])

      refute Map.has_key?(claims, "employee_id")
      refute Map.has_key?(claims, "employee_notes")
    end

    test "emits integer values as numbers and booleans as booleans" do
      org = organization_fixture()
      user = user_for_organization_fixture(org)

      assert {:ok, _} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "department_count",
                 "type" => "integer",
                 "claim_scope" => "profile"
               })

      assert {:ok, _} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "is_manager",
                 "type" => "boolean",
                 "claim_scope" => "profile"
               })

      assert {:ok, _} =
               Accounts.update_user_custom_attributes(user, %{
                 "department_count" => "3",
                 "is_manager" => "true"
               })

      claims = OAuth.generate_userinfo_claims(user, ["profile"])

      assert claims["department_count"] == 3
      assert claims["is_manager"] == true
    end

    test "custom claims are included in the custom_claims/2 helper" do
      org = organization_fixture()
      user = user_for_organization_fixture(org)

      assert {:ok, _} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "employee_id",
                 "type" => "string",
                 "claim_scope" => "profile"
               })

      assert {:ok, _} = Accounts.update_user_custom_attributes(user, %{"employee_id" => "E-123"})

      assert OAuth.custom_claims(user, ["profile"]) == %{"employee_id" => "E-123"}
      assert OAuth.custom_claims(user, ["email"]) == %{}
    end
  end

  describe "discovery claims_supported" do
    test "advertises exposed custom attributes" do
      org = organization_fixture()

      assert {:ok, _} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "employee_id",
                 "type" => "string",
                 "claim_scope" => "profile"
               })

      assert {:ok, _} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "internal_note",
                 "type" => "string"
               })

      # The claims_supported function is private; test through the discovery
      # controller path instead. Here we verify the underlying data source.
      exposed = Accounts.list_claim_attributes(org.id)

      assert Enum.map(exposed, & &1.name) == ["employee_id"]
    end
  end
end
