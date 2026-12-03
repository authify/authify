defmodule Authify.CustomScopesTest do
  use Authify.DataCase, async: true

  alias Authify.Accounts

  import Authify.AccountsFixtures

  describe "custom scope definitions" do
    test "creates a custom scope with defaults" do
      org = organization_fixture()

      assert {:ok, scope} =
               Accounts.create_custom_scope(org.id, %{
                 "name" => "employee_extended_info",
                 "description" => "Extended employee information"
               })

      assert scope.organization_id == org.id
      assert scope.name == "employee_extended_info"
      assert scope.description == "Extended employee information"
    end

    test "rejects invalid names" do
      org = organization_fixture()

      for invalid_name <- ["Employee Extended Info", "has:colon", "-leading-dash", "x"] do
        assert {:error, changeset} =
                 Accounts.create_custom_scope(org.id, %{"name" => invalid_name})

        assert errors_on(changeset)[:name] != nil
      end
    end

    test "rejects names that collide with built-in scopes" do
      org = organization_fixture()

      for builtin <- Authify.Scopes.oauth_scopes() do
        assert {:error, changeset} =
                 Accounts.create_custom_scope(org.id, %{"name" => builtin})

        assert "is reserved by a built-in scope" in errors_on(changeset).name
      end
    end

    test "enforces uniqueness per organization" do
      org = organization_fixture()

      assert {:ok, _} =
               Accounts.create_custom_scope(org.id, %{"name" => "employee_extended_info"})

      assert {:error, changeset} =
               Accounts.create_custom_scope(org.id, %{"name" => "employee_extended_info"})

      assert errors_on(changeset)[:name] != nil
    end

    test "lists definitions scoped to the organization" do
      org = organization_fixture()
      other_org = organization_fixture()

      assert {:ok, _} =
               Accounts.create_custom_scope(org.id, %{"name" => "employee_extended_info"})

      assert {:ok, _} =
               Accounts.create_custom_scope(other_org.id, %{"name" => "employee_extended_info"})

      definitions = Accounts.list_custom_scopes(org.id)

      assert length(definitions) == 1
      assert hd(definitions).name == "employee_extended_info"
    end

    test "custom_scope_map returns name => description" do
      org = organization_fixture()

      assert {:ok, _} =
               Accounts.create_custom_scope(org.id, %{
                 "name" => "employee_extended_info",
                 "description" => "Extended info"
               })

      assert Accounts.custom_scope_map(org.id) == %{
               "employee_extended_info" => "Extended info"
             }
    end

    test "list_custom_scope_names returns the names" do
      org = organization_fixture()

      assert {:ok, _} =
               Accounts.create_custom_scope(org.id, %{"name" => "employee_extended_info"})

      assert Accounts.list_custom_scope_names(org.id) == ["employee_extended_info"]
    end

    test "updates a definition" do
      org = organization_fixture()

      assert {:ok, scope} =
               Accounts.create_custom_scope(org.id, %{"name" => "employee_extended_info"})

      assert {:ok, updated} =
               Accounts.update_custom_scope(scope, %{"description" => "Updated description"})

      assert updated.description == "Updated description"
    end

    test "deletes a definition" do
      org = organization_fixture()

      assert {:ok, scope} =
               Accounts.create_custom_scope(org.id, %{"name" => "employee_extended_info"})

      assert {:ok, _} = Accounts.delete_custom_scope(scope)
      assert Accounts.list_custom_scopes(org.id) == []
    end
  end

  describe "claim_scope hard-validation" do
    test "accepts a custom scope name as claim_scope" do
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

    test "rejects a claim_scope that is not a known scope" do
      org = organization_fixture()

      assert {:error, changeset} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "employee_id",
                 "type" => "string",
                 "claim_scope" => "employee_extended_info"
               })

      assert "is not a known scope for this organization" in errors_on(changeset).claim_scope
    end

    test "accepts a built-in OAuth scope as claim_scope" do
      org = organization_fixture()

      assert {:ok, attribute} =
               Accounts.create_custom_attribute(org.id, %{
                 "name" => "employee_id",
                 "type" => "string",
                 "claim_scope" => "profile"
               })

      assert attribute.claim_scope == "profile"
    end
  end
end
