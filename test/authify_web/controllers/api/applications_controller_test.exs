defmodule AuthifyWeb.API.ApplicationsControllerTest do
  use AuthifyWeb.ConnCase, async: true

  import Authify.AccountsFixtures
  import Authify.OAuthFixtures

  alias Authify.OAuth

  setup %{conn: conn} do
    organization = organization_fixture()
    admin_user = user_fixture(organization: organization, role: "admin")

    # Set up API headers and authentication as admin
    conn =
      conn
      |> put_req_header("accept", "application/vnd.authify.v1+json")
      |> put_req_header("content-type", "application/vnd.authify.v1+json")
      |> log_in_user(admin_user)
      |> assign(:current_user, admin_user)
      |> assign(:current_organization, organization)
      |> assign(:api_authenticated, true)
      |> assign(:current_scopes, ["applications:read", "applications:write"])

    %{conn: conn, admin_user: admin_user, organization: organization}
  end

  describe "GET /api/applications" do
    test "returns paginated list of applications with HATEOAS", %{
      conn: conn,
      organization: organization
    } do
      _application1 = application_fixture(organization: organization)
      _application2 = application_fixture(organization: organization)

      conn = get(conn, "/#{organization.slug}/api/applications")

      assert %{
               "data" => applications,
               "links" => %{
                 "self" => _self_link,
                 "first" => _first_link
               },
               "meta" => %{
                 "total" => 2,
                 "page" => 1,
                 "per_page" => 25
               }
             } = json_response(conn, 200)

      assert length(applications) == 2

      # Check application structure
      app_data = List.first(applications)

      assert %{
               "id" => _,
               "type" => "application",
               "attributes" => attributes,
               "links" => %{"self" => _self_link}
             } = app_data

      # Ensure client_secret is not exposed
      refute Map.has_key?(attributes, "client_secret")
      assert Map.has_key?(attributes, "client_id")
      assert Map.has_key?(attributes, "name")

      # Scopes are an association, so they must be serialized explicitly (#205)
      assert Enum.sort(attributes["scopes"]) == ["email", "openid", "profile"]
    end

    test "returns scopes as an array rather than the default fallback (#205)", %{
      conn: conn,
      organization: organization
    } do
      application_fixture(organization: organization, scopes: "openid profile")

      conn = get(conn, "/#{organization.slug}/api/applications")

      assert %{"data" => [%{"attributes" => attributes}]} = json_response(conn, 200)

      assert Enum.sort(attributes["scopes"]) == ["openid", "profile"]
    end

    test "supports pagination parameters", %{conn: conn, organization: organization} do
      application_fixture(organization: organization)
      application_fixture(organization: organization)

      conn = get(conn, "/#{organization.slug}/api/applications?page=1&per_page=1")

      assert %{
               "data" => applications,
               "meta" => %{
                 "total" => 2,
                 "page" => 1,
                 "per_page" => 1
               }
             } = json_response(conn, 200)

      assert length(applications) == 1
    end

    test "requires appropriate Management API scopes", %{conn: conn, organization: organization} do
      application_fixture(organization: organization)

      # Set up connection without application scopes
      conn =
        conn
        |> assign(:current_scopes, ["profile:read"])

      conn = get(conn, "/#{organization.slug}/api/applications")

      response = json_response(conn, 403)
      assert response["error"]["type"] == "insufficient_scope"
    end
  end

  describe "GET /api/applications/:id" do
    test "returns application details", %{conn: conn, organization: organization} do
      application = application_fixture(organization: organization, scopes: "openid email")

      conn = get(conn, "/#{organization.slug}/api/applications/#{application.id}")

      assert %{
               "data" => %{
                 "id" => id,
                 "type" => "application",
                 "attributes" => attributes,
                 "links" => %{"self" => _self_link}
               }
             } = json_response(conn, 200)

      assert id == to_string(application.id)
      assert attributes["name"] == application.name
      assert attributes["client_id"] == application.client_id
      refute Map.has_key?(attributes, "client_secret")

      # Scopes are an association, so they must be serialized explicitly (#205).
      # Use non-default scopes so a hardcoded fallback would fail this assertion.
      assert Enum.sort(attributes["scopes"]) == ["email", "openid"]
    end

    test "returns 404 for non-existent application", %{conn: conn, organization: organization} do
      conn = get(conn, "/#{organization.slug}/api/applications/99999")

      assert %{
               "error" => %{
                 "type" => "resource_not_found",
                 "message" => "Application not found in organization"
               }
             } = json_response(conn, 404)
    end

    test "requires appropriate Management API scopes", %{conn: conn, organization: organization} do
      application = application_fixture(organization: organization)

      # Set up connection without application scopes
      conn =
        conn
        |> assign(:current_scopes, ["profile:read"])

      conn = get(conn, "/#{organization.slug}/api/applications/#{application.id}")

      response = json_response(conn, 403)
      assert response["error"]["type"] == "insufficient_scope"
    end
  end

  describe "POST /api/applications" do
    test "creates application with valid data", %{conn: conn, organization: organization} do
      application_attrs = %{
        "application" => %{
          "name" => "Test App",
          "description" => "A test application",
          "redirect_uris" => "https://example.com/callback",
          "scopes" => "openid email"
        }
      }

      conn = post(conn, "/#{organization.slug}/api/applications", application_attrs)

      assert %{
               "data" => %{
                 "type" => "application",
                 "attributes" => attributes
               }
             } = json_response(conn, 201)

      assert attributes["name"] == "Test App"
      assert attributes["description"] == "A test application"
      assert Map.has_key?(attributes, "client_id")
      assert Map.has_key?(attributes, "client_secret")
      assert String.length(attributes["client_secret"]) > 0

      # Scopes are an association, so they must be serialized explicitly (#205).
      # Use non-default scopes so a hardcoded fallback would fail this assertion.
      assert Enum.sort(attributes["scopes"]) == ["email", "openid"]
    end

    test "returns validation errors for invalid data", %{conn: conn, organization: organization} do
      invalid_attrs = %{
        "application" => %{
          "name" => "",
          "redirect_uris" => "invalid-uri"
        }
      }

      conn = post(conn, "/#{organization.slug}/api/applications", invalid_attrs)

      assert %{
               "error" => %{
                 "type" => "validation_failed",
                 "details" => details
               }
             } = json_response(conn, 422)

      assert details["name"]
      assert details["redirect_uris"]
    end

    test "rejects top-level scopes outside the application envelope (#205)", %{
      conn: conn,
      organization: organization
    } do
      application_attrs = %{
        "application" => %{"name" => "Test App", "redirect_uris" => "https://example.com/cb"},
        "scopes" => "openid profile"
      }

      conn = post(conn, "/#{organization.slug}/api/applications", application_attrs)

      assert %{
               "error" => %{
                 "type" => "validation_failed",
                 "details" => %{"unexpected_params" => [message]}
               }
             } = json_response(conn, 422)

      assert message =~ "scopes"
      refute OAuth.list_oauth_applications(organization) |> Enum.any?(&(&1.name == "Test App"))
    end

    test "rejects requests missing the application envelope (#205)", %{
      conn: conn,
      organization: organization
    } do
      conn = post(conn, "/#{organization.slug}/api/applications", %{"name" => "Test App"})

      assert %{
               "error" => %{
                 "type" => "validation_failed",
                 "details" => %{"application" => ["is required"]}
               }
             } = json_response(conn, 422)
    end

    test "ignores query-string params when validating the body (#205)", %{
      conn: conn,
      organization: organization
    } do
      application_attrs = %{
        "application" => %{"name" => "Test App", "redirect_uris" => "https://example.com/cb"}
      }

      conn = post(conn, "/#{organization.slug}/api/applications?foo=bar", application_attrs)

      assert %{"data" => %{"attributes" => attributes}} = json_response(conn, 201)
      assert attributes["name"] == "Test App"
    end

    test "requires appropriate Management API scopes", %{conn: conn, organization: organization} do
      # Set up connection without application scopes
      conn =
        conn
        |> assign(:current_scopes, ["profile:read"])

      application_attrs = %{
        "application" => %{
          "name" => "Test App",
          "description" => "A test application",
          "redirect_uris" => "https://example.com/callback",
          "scopes" => "openid profile email"
        }
      }

      conn = post(conn, "/#{organization.slug}/api/applications", application_attrs)

      response = json_response(conn, 403)
      assert response["error"]["type"] == "insufficient_scope"
    end
  end

  describe "PUT /api/applications/:id" do
    test "updates application with valid data", %{conn: conn, organization: organization} do
      application = application_fixture(organization: organization)

      update_attrs = %{
        "application" => %{
          "name" => "Updated App",
          "description" => "Updated description"
        }
      }

      conn = put(conn, "/#{organization.slug}/api/applications/#{application.id}", update_attrs)

      assert %{
               "data" => %{
                 "attributes" => attributes
               }
             } = json_response(conn, 200)

      assert attributes["name"] == "Updated App"
      assert attributes["description"] == "Updated description"
    end

    test "updates scopes and returns them in the response (#205)", %{
      conn: conn,
      organization: organization
    } do
      application = application_fixture(organization: organization)

      update_attrs = %{"application" => %{"scopes" => ["openid", "email"]}}

      conn = put(conn, "/#{organization.slug}/api/applications/#{application.id}", update_attrs)

      assert %{"data" => %{"attributes" => attributes}} = json_response(conn, 200)
      assert Enum.sort(attributes["scopes"]) == ["email", "openid"]

      reloaded = OAuth.get_application!(application.id, organization)
      assert Enum.sort(Authify.OAuth.Application.scopes_list(reloaded)) == ["email", "openid"]
    end

    test "rejects top-level scopes outside the application envelope (#205)", %{
      conn: conn,
      organization: organization
    } do
      application =
        application_fixture(organization: organization, scopes: "openid profile email")

      update_attrs = %{"application" => %{"name" => "Updated"}, "scopes" => "openid"}

      conn = put(conn, "/#{organization.slug}/api/applications/#{application.id}", update_attrs)

      assert %{
               "error" => %{
                 "type" => "validation_failed",
                 "details" => %{"unexpected_params" => [message]}
               }
             } = json_response(conn, 422)

      assert message =~ "scopes"

      reloaded = OAuth.get_application!(application.id, organization)
      assert reloaded.name != "Updated"

      assert Enum.sort(Authify.OAuth.Application.scopes_list(reloaded)) == [
               "email",
               "openid",
               "profile"
             ]
    end

    test "rejects requests missing the application envelope (#205)", %{
      conn: conn,
      organization: organization
    } do
      application = application_fixture(organization: organization)

      conn =
        put(conn, "/#{organization.slug}/api/applications/#{application.id}", %{"name" => "x"})

      assert %{
               "error" => %{
                 "type" => "validation_failed",
                 "details" => %{"application" => ["is required"]}
               }
             } = json_response(conn, 422)
    end

    test "returns 404 for non-existent application", %{conn: conn, organization: organization} do
      update_attrs = %{
        "application" => %{
          "name" => "Updated App"
        }
      }

      conn = put(conn, "/#{organization.slug}/api/applications/99999", update_attrs)

      assert %{
               "error" => %{
                 "type" => "resource_not_found",
                 "message" => "Application not found in organization"
               }
             } = json_response(conn, 404)
    end

    test "requires appropriate Management API scopes", %{conn: conn, organization: organization} do
      application = application_fixture(organization: organization)

      # Set up connection without application scopes
      conn =
        conn
        |> assign(:current_scopes, ["profile:read"])

      update_attrs = %{
        "application" => %{
          "name" => "Updated App",
          "description" => "Updated description"
        }
      }

      conn = put(conn, "/#{organization.slug}/api/applications/#{application.id}", update_attrs)

      response = json_response(conn, 403)
      assert response["error"]["type"] == "insufficient_scope"
    end
  end

  describe "DELETE /api/applications/:id" do
    test "deletes application", %{conn: conn, organization: organization} do
      application = application_fixture(organization: organization)

      conn = delete(conn, "/#{organization.slug}/api/applications/#{application.id}")

      assert response(conn, 204)
    end

    test "returns 404 for non-existent application", %{conn: conn, organization: organization} do
      conn = delete(conn, "/#{organization.slug}/api/applications/99999")

      assert %{
               "error" => %{
                 "type" => "resource_not_found",
                 "message" => "Application not found in organization"
               }
             } = json_response(conn, 404)
    end

    test "requires appropriate Management API scopes", %{conn: conn, organization: organization} do
      application = application_fixture(organization: organization)

      # Set up connection without application scopes
      conn =
        conn
        |> assign(:current_scopes, ["profile:read"])

      conn = delete(conn, "/#{organization.slug}/api/applications/#{application.id}")

      response = json_response(conn, 403)
      assert response["error"]["type"] == "insufficient_scope"
    end
  end

  describe "POST /api/applications/:application_id/regenerate-secret" do
    test "regenerates client secret", %{conn: conn, organization: organization} do
      application = application_fixture(organization: organization, scopes: "openid email")
      original_secret = application.client_secret

      conn =
        post(conn, "/#{organization.slug}/api/applications/#{application.id}/regenerate-secret")

      assert %{
               "data" => %{
                 "attributes" => attributes
               }
             } = json_response(conn, 200)

      # The new secret should be returned in the response
      assert Map.has_key?(attributes, "client_secret")
      new_secret = attributes["client_secret"]
      assert new_secret != original_secret
      assert String.length(new_secret) > 0

      # Scopes are an association, so they must be serialized explicitly (#205).
      # Use non-default scopes so a hardcoded fallback would fail this assertion.
      assert Enum.sort(attributes["scopes"]) == ["email", "openid"]

      # ...and it should actually be persisted (#204)
      reloaded = OAuth.get_application!(application.id, organization)
      assert reloaded.client_secret == new_secret
      refute reloaded.client_secret == original_secret
    end

    test "regenerated secret is usable for token endpoint auth", %{
      conn: conn,
      organization: organization
    } do
      application = application_fixture(organization: organization)

      conn =
        post(conn, "/#{organization.slug}/api/applications/#{application.id}/regenerate-secret")

      assert %{"data" => %{"attributes" => %{"client_secret" => new_secret}}} =
               json_response(conn, 200)

      assert OAuth.get_application_by_client_id(application.client_id, organization)
             |> Map.fetch!(:client_secret) == new_secret
    end

    test "returns 404 for non-existent application", %{conn: conn, organization: organization} do
      conn = post(conn, "/#{organization.slug}/api/applications/99999/regenerate-secret")

      assert %{
               "error" => %{
                 "type" => "resource_not_found",
                 "message" => "Application not found in organization"
               }
             } = json_response(conn, 404)
    end

    test "requires appropriate Management API scopes", %{conn: conn, organization: organization} do
      # Create a management API app
      mgmt_app = management_api_application_fixture(organization: organization)

      # Set up connection with only oauth app scopes (not management_app scopes)
      conn =
        conn
        |> assign(:current_scopes, ["applications:read"])

      conn = post(conn, "/#{organization.slug}/api/applications/#{mgmt_app.id}/regenerate-secret")

      response = json_response(conn, 403)
      assert response["error"]["type"] == "insufficient_scope"
    end
  end

  describe "admin actor gating" do
    test "rejects a non-administrator creating an application", %{
      conn: conn,
      organization: organization
    } do
      # Application management can grant management scopes and mint
      # service-account credentials, so it requires an administrator actor.
      regular_user = user_fixture(organization: organization, role: "user")

      conn =
        conn
        |> assign(:current_user, regular_user)

      application_attrs = %{
        "application" => %{
          "name" => "Test App",
          "redirect_uris" => "https://example.com/callback",
          "scopes" => "openid email"
        }
      }

      response =
        conn
        |> post("/#{organization.slug}/api/applications", application_attrs)
        |> json_response(403)

      assert response["error"]["type"] == "insufficient_permissions"
    end

    test "rejects a non-administrator minting a management_api_app with client_credentials", %{
      conn: conn,
      organization: organization
    } do
      # Escalation path: a non-admin holding management scopes tries to mint a
      # service-account application whose actor would pass admin_actor?/1 and
      # bypass every admin gate. The admin-actor gate blocks it.
      regular_user = user_fixture(organization: organization, role: "user")

      conn =
        conn
        |> assign(:current_user, regular_user)
        |> assign(:current_scopes, ["management_app:read", "management_app:write"])

      application_attrs = %{
        "application" => %{
          "name" => "Escalation App",
          "application_type" => "management_api_app",
          "grant_types" => "client_credentials",
          "scopes" => "users:write certificates:write"
        }
      }

      response =
        conn
        |> post("/#{organization.slug}/api/applications", application_attrs)
        |> json_response(403)

      assert response["error"]["type"] == "insufficient_permissions"

      # No application was created
      {apps, _total} =
        OAuth.list_all_applications(organization, ["management_api_app"], page: 1, per_page: 25)

      assert apps == []
    end

    test "allows an administrator to create a management_api_app", %{
      conn: conn,
      organization: organization
    } do
      # Legitimate flow: an administrator holding the assigned scope can mint
      # a service-account application with that management scope.
      conn =
        conn
        |> assign(:current_scopes, [
          "management_app:read",
          "management_app:write",
          "users:write"
        ])

      application_attrs = %{
        "application" => %{
          "name" => "Service Account",
          "application_type" => "management_api_app",
          "grant_types" => "client_credentials",
          "scopes" => "users:write"
        }
      }

      assert %{"data" => %{"attributes" => attributes}} =
               conn
               |> post("/#{organization.slug}/api/applications", application_attrs)
               |> json_response(201)

      assert attributes["application_type"] == "management_api_app"
    end

    test "rejects a narrow-scoped administrator minting an app with broader scopes", %{
      conn: conn,
      organization: organization
    } do
      # A narrow-scoped admin credential must not mint an admin-capable app
      # with a management scope it does not hold.
      conn =
        conn
        |> assign(:current_scopes, ["management_app:read", "management_app:write"])

      application_attrs = %{
        "application" => %{
          "name" => "Escalation App",
          "application_type" => "management_api_app",
          "grant_types" => "client_credentials",
          "scopes" => "users:write certificates:write"
        }
      }

      response =
        conn
        |> post("/#{organization.slug}/api/applications", application_attrs)
        |> json_response(403)

      assert response["error"]["type"] == "insufficient_scope"

      # No application was created
      {apps, _total} =
        OAuth.list_all_applications(organization, ["management_api_app"], page: 1, per_page: 25)

      assert apps == []
    end

    test "allows standard OAuth scopes the caller does not hold", %{
      conn: conn,
      organization: organization
    } do
      # Standard OAuth scopes (openid/profile/email) are not management
      # capabilities, so creating an oauth2_app with them does not require the
      # caller to hold them.
      application_attrs = %{
        "application" => %{
          "name" => "OAuth App",
          "redirect_uris" => "https://example.com/callback",
          "scopes" => "openid email"
        }
      }

      assert %{"data" => %{"attributes" => _attributes}} =
               conn
               |> post("/#{organization.slug}/api/applications", application_attrs)
               |> json_response(201)
    end

    test "rejects a service-account credential minting an app with broader scopes", %{
      conn: conn,
      organization: organization
    } do
      # A narrow service-account credential must not mint an admin-capable
      # application with a management scope it does not hold.
      conn =
        conn
        |> assign(:actor_type, :application)
        |> assign(:current_scopes, ["management_app:write"])

      application_attrs = %{
        "application" => %{
          "name" => "Service Escalation",
          "application_type" => "management_api_app",
          "grant_types" => "client_credentials",
          "scopes" => "users:write"
        }
      }

      response =
        conn
        |> post("/#{organization.slug}/api/applications", application_attrs)
        |> json_response(403)

      assert response["error"]["type"] == "insufficient_scope"
    end

    test "rejects a narrow-scoped administrator updating a broader app while omitting scopes", %{
      conn: conn,
      organization: organization
    } do
      # An existing management_api_app carrying broad privileged scopes.
      app = management_api_application_fixture(organization: organization)

      original_scopes =
        app.id
        |> OAuth.get_application!(organization)
        |> Authify.OAuth.Application.scopes_list()

      # The caller is an organization administrator but holds only the
      # management_app scopes, not the app's broader privileged scopes.
      conn =
        conn
        |> assign(:current_scopes, ["management_app:read", "management_app:write"])

      # Omit scopes entirely; only rename the app. The update must be refused
      # because the resulting (existing) scopes exceed the caller's.
      update_attrs = %{"application" => %{"name" => "Renamed"}}

      response =
        conn
        |> put("/#{organization.slug}/api/applications/#{app.id}", update_attrs)
        |> json_response(403)

      assert response["error"]["type"] == "insufficient_scope"

      # The application is unchanged: name and scopes are preserved.
      reloaded = OAuth.get_application!(app.id, organization)
      assert reloaded.name == "Test Management API Client"

      assert Enum.sort(Authify.OAuth.Application.scopes_list(reloaded)) ==
               Enum.sort(original_scopes)
    end

    test "rejects a narrow-scoped administrator blanking scopes on a broader app", %{
      conn: conn,
      organization: organization
    } do
      app = management_api_application_fixture(organization: organization)

      conn =
        conn
        |> assign(:current_scopes, ["management_app:read", "management_app:write"])

      # An empty scope list keeps the existing scopes, so a blank `scopes`
      # cannot be used to slip past the entitlement check.
      update_attrs = %{"application" => %{"scopes" => "", "name" => "Blanked"}}

      response =
        conn
        |> put("/#{organization.slug}/api/applications/#{app.id}", update_attrs)
        |> json_response(403)

      assert response["error"]["type"] == "insufficient_scope"

      reloaded = OAuth.get_application!(app.id, organization)
      assert reloaded.name == "Test Management API Client"
    end

    test "rejects a narrow-scoped administrator adding client_credentials to a broader app", %{
      conn: conn,
      organization: organization
    } do
      app = management_api_application_fixture(organization: organization)
      original_grant_types = OAuth.get_application!(app.id, organization).grant_types

      conn =
        conn
        |> assign(:current_scopes, ["management_app:read", "management_app:write"])

      # Attempt to enable the client_credentials grant on the broader app. The
      # update is refused because the app's existing scopes exceed the
      # caller's, so no broader token can be minted.
      update_attrs = %{
        "application" => %{"grant_types" => "client_credentials authorization_code refresh_token"}
      }

      response =
        conn
        |> put("/#{organization.slug}/api/applications/#{app.id}", update_attrs)
        |> json_response(403)

      assert response["error"]["type"] == "insufficient_scope"

      reloaded = OAuth.get_application!(app.id, organization)
      assert reloaded.grant_types == original_grant_types
      refute Authify.OAuth.Application.supports_grant_type?(reloaded, "client_credentials")
    end

    test "rejects a narrow-scoped administrator regenerating a broader app's secret", %{
      conn: conn,
      organization: organization
    } do
      app = management_api_application_fixture(organization: organization)
      original_secret = OAuth.get_application!(app.id, organization).client_secret

      conn =
        conn
        |> assign(:current_scopes, ["management_app:read", "management_app:write"])

      response =
        conn
        |> post("/#{organization.slug}/api/applications/#{app.id}/regenerate-secret")
        |> json_response(403)

      assert response["error"]["type"] == "insufficient_scope"

      # The secret is unchanged.
      reloaded = OAuth.get_application!(app.id, organization)
      assert reloaded.client_secret == original_secret
    end

    test "allows a full-authority administrator to update a broader app without changing scopes",
         %{
           conn: conn,
           organization: organization
         } do
      # The update changeset requires a redirect_uri; management apps default
      # to a blank one, so set one to exercise the post-gate update path (a
      # pre-existing requirement unrelated to the entitlement gate).
      app =
        management_api_application_fixture(%{
          organization: organization,
          redirect_uris: "https://example.com/cb"
        })

      original_scopes =
        app.id
        |> OAuth.get_application!(organization)
        |> Authify.OAuth.Application.scopes_list()

      # A full-authority administrator holds every management scope, so the
      # app's existing scopes are within the caller's entitlement.
      conn =
        conn
        |> assign(:current_scopes, Authify.Scopes.management_api_scopes())

      update_attrs = %{"application" => %{"name" => "Renamed By Full Admin"}}

      assert %{"data" => %{"attributes" => attributes}} =
               conn
               |> put("/#{organization.slug}/api/applications/#{app.id}", update_attrs)
               |> json_response(200)

      assert attributes["name"] == "Renamed By Full Admin"

      reloaded = OAuth.get_application!(app.id, organization)

      assert Enum.sort(Authify.OAuth.Application.scopes_list(reloaded)) ==
               Enum.sort(original_scopes)
    end

    test "allows a full-authority administrator to regenerate a broader app's secret", %{
      conn: conn,
      organization: organization
    } do
      app = management_api_application_fixture(organization: organization)

      conn =
        conn
        |> assign(:current_scopes, Authify.Scopes.management_api_scopes())

      assert %{"data" => %{"attributes" => attributes}} =
               conn
               |> post("/#{organization.slug}/api/applications/#{app.id}/regenerate-secret")
               |> json_response(200)

      # The gate passed (the caller holds every scope the app carries) and a
      # fresh secret was issued and persisted.
      assert attributes["client_secret"]
      assert attributes["client_secret"] != app.client_secret

      reloaded = OAuth.get_application!(app.id, organization)
      assert reloaded.client_secret == attributes["client_secret"]
    end

    test "rejects a non-administrator updating an application", %{
      conn: conn,
      organization: organization
    } do
      application = application_fixture(organization: organization)
      regular_user = user_fixture(organization: organization, role: "user")

      conn =
        conn
        |> assign(:current_user, regular_user)

      response =
        conn
        |> put(
          "/#{organization.slug}/api/applications/#{application.id}",
          %{"application" => %{"name" => "Updated"}}
        )
        |> json_response(403)

      assert response["error"]["type"] == "insufficient_permissions"
    end

    test "rejects a non-administrator deleting an application", %{
      conn: conn,
      organization: organization
    } do
      application = application_fixture(organization: organization)
      regular_user = user_fixture(organization: organization, role: "user")

      conn =
        conn
        |> assign(:current_user, regular_user)

      response =
        conn
        |> delete("/#{organization.slug}/api/applications/#{application.id}")
        |> json_response(403)

      assert response["error"]["type"] == "insufficient_permissions"

      # The application still exists
      assert OAuth.get_application!(application.id, organization)
    end

    test "rejects a non-administrator regenerating a client secret", %{
      conn: conn,
      organization: organization
    } do
      application = application_fixture(organization: organization)
      regular_user = user_fixture(organization: organization, role: "user")

      conn =
        conn
        |> assign(:current_user, regular_user)

      response =
        conn
        |> post("/#{organization.slug}/api/applications/#{application.id}/regenerate-secret")
        |> json_response(403)

      assert response["error"]["type"] == "insufficient_permissions"
    end
  end
end
