defmodule AuthifyWeb.OrganizationsControllerTest do
  # async: false — the delete action issues a cascading DELETE across ~14 tables
  # with ON DELETE CASCADE. Under concurrent MySQL sandbox transactions this
  # contends on locks and can exceed DBConnection's 15s holder deadline,
  # surfacing as "socket closed". Ecto's sandbox docs warn that MySQL does not
  # support concurrent transactional tests for exactly this reason.
  use AuthifyWeb.ConnCase, async: false

  import Authify.AccountsFixtures

  setup %{conn: conn} do
    global_org = Authify.Accounts.get_organization_by_slug("authify-global")
    global_admin = user_fixture(organization: global_org, role: "admin")

    conn =
      conn
      |> log_in_user(global_admin)
      |> assign(:current_user, global_admin)
      |> assign(:current_organization, global_org)

    %{conn: conn, global_admin: global_admin, global_org: global_org}
  end

  describe "audit logging" do
    test "logs organization creation", %{
      conn: conn,
      global_admin: global_admin,
      global_org: global_org
    } do
      ref = :telemetry_test.attach_event_handlers(self(), [[:authify, :audit_log, :event]])
      admin_id = global_admin.id

      create_attrs = %{
        name: "Audit Test Org",
        slug: "audit-test-org-#{System.unique_integer([:positive])}"
      }

      post(conn, ~p"/#{global_org.slug}/organizations", organization: create_attrs)

      assert_receive {[:authify, :audit_log, :event], ^ref, _,
                      %{event_type: "organization_created", actor_id: ^admin_id} = metadata}

      assert metadata.actor_type == "user"
      assert metadata.resource_type == "organization"
      assert metadata.outcome == "success"

      :telemetry.detach(ref)
    end

    test "logs organization updates", %{
      conn: conn,
      global_admin: global_admin,
      global_org: global_org
    } do
      ref = :telemetry_test.attach_event_handlers(self(), [[:authify, :audit_log, :event]])
      admin_id = global_admin.id

      test_org = organization_fixture()
      org_id = test_org.id

      put(conn, ~p"/#{global_org.slug}/organizations/#{test_org.id}",
        organization: %{name: "Updated Org Name"}
      )

      assert_receive {[:authify, :audit_log, :event], ^ref, _,
                      %{
                        event_type: "organization_updated",
                        actor_id: ^admin_id,
                        resource_id: ^org_id
                      } = metadata}

      assert metadata.actor_type == "user"
      assert metadata.resource_type == "organization"
      assert metadata.outcome == "success"

      :telemetry.detach(ref)
    end

    test "logs organization deletion", %{
      conn: conn,
      global_admin: global_admin,
      global_org: global_org
    } do
      ref = :telemetry_test.attach_event_handlers(self(), [[:authify, :audit_log, :event]])
      admin_id = global_admin.id

      test_org = organization_fixture()
      org_id = test_org.id

      delete(conn, ~p"/#{global_org.slug}/organizations/#{test_org.id}")

      assert_receive {[:authify, :audit_log, :event], ^ref, _,
                      %{
                        event_type: "organization_deleted",
                        actor_id: ^admin_id,
                        resource_id: ^org_id
                      } = metadata}

      assert metadata.actor_type == "user"
      assert metadata.resource_type == "organization"
      assert metadata.outcome == "success"

      :telemetry.detach(ref)
    end
  end

  describe "global organization guards" do
    test "cannot delete the global organization", %{conn: conn, global_org: global_org} do
      conn = delete(conn, ~p"/#{global_org.slug}/organizations/#{global_org.id}")

      assert redirected_to(conn) == ~p"/#{global_org.slug}/organizations"
      assert Phoenix.Flash.get(conn.assigns.flash, :error) =~ "Cannot delete the global"

      # The global organization still exists
      assert Authify.Accounts.get_organization_by_slug("authify-global")
    end

    test "cannot disable the global organization", %{conn: conn, global_org: global_org} do
      conn = patch(conn, ~p"/#{global_org.slug}/organizations/#{global_org.id}/disable")

      assert redirected_to(conn) == ~p"/#{global_org.slug}/organizations/#{global_org.id}"
      assert Phoenix.Flash.get(conn.assigns.flash, :error) =~ "Cannot disable the global"

      # The global organization is still active
      assert Authify.Accounts.get_organization_by_slug("authify-global").active
    end

    test "can disable a non-global organization", %{conn: conn} do
      test_org = organization_fixture()

      conn =
        patch(
          conn,
          ~p"/#{conn.assigns.current_organization.slug}/organizations/#{test_org.id}/disable"
        )

      assert redirected_to(conn) ==
               ~p"/#{conn.assigns.current_organization.slug}/organizations/#{test_org.id}"

      refute Authify.Repo.reload!(test_org).active
    end
  end

  describe "global organization update guards" do
    test "generic update cannot disable the global organization", %{
      conn: conn,
      global_org: global_org
    } do
      conn =
        patch(conn, ~p"/#{global_org.slug}/organizations/#{global_org.id}",
          organization: %{active: false}
        )

      # The guard rejects the change instead of applying it
      assert html_response(conn, 200) =~ "cannot disable the global organization"

      assert Authify.Accounts.get_organization_by_slug("authify-global").active
    end

    test "generic update cannot disable the global organization with a nil status", %{
      conn: conn,
      global_org: global_org
    } do
      # A nil status casts successfully and would deactivate the organization
      # unless the guard rejects any status change that is not an explicit
      # enable.
      conn =
        patch(conn, ~p"/#{global_org.slug}/organizations/#{global_org.id}",
          organization: %{active: nil}
        )

      assert html_response(conn, 200) =~ "cannot disable the global organization"

      assert Authify.Accounts.get_organization_by_slug("authify-global").active
    end

    test "generic update cannot re-slug the global organization", %{
      conn: conn,
      global_org: global_org
    } do
      conn =
        patch(conn, ~p"/#{global_org.slug}/organizations/#{global_org.id}",
          organization: %{slug: "hijacked-global"}
        )

      assert html_response(conn, 200) =~ "cannot change the global organization"

      assert Authify.Accounts.get_organization_by_slug("authify-global").id == global_org.id
    end

    test "generic update can still rename the global organization", %{
      conn: conn,
      global_org: global_org
    } do
      conn =
        patch(conn, ~p"/#{global_org.slug}/organizations/#{global_org.id}",
          organization: %{name: "Authify Global Renamed"}
        )

      assert redirected_to(conn) == ~p"/#{global_org.slug}/organizations/#{global_org.id}"

      updated_org = Authify.Accounts.get_organization_by_slug("authify-global")
      assert updated_org.name == "Authify Global Renamed"
      assert updated_org.active
    end
  end
end
