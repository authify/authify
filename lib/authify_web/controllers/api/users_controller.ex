defmodule AuthifyWeb.API.UsersController do
  use AuthifyWeb.API.BaseController

  alias Authify.Accounts
  alias Authify.Accounts.User
  alias Authify.Stats
  alias AuthifyWeb.Helpers.AuditHelper

  @doc """
  GET /{org_slug}/api/users

  List users in the current organization with pagination.
  Requires users:read scope.
  """
  def index(conn, params) do
    case ensure_scope(conn, "users:read") do
      :ok ->
        organization = conn.assigns.current_organization

        {page, per_page} =
          AuthifyWeb.Controllers.Shared.ResourceHelpers.parse_api_pagination(params)

        users = Accounts.list_users(organization.id, page: page, per_page: per_page)
        total_count = Stats.count_users(organization.id)

        render_collection_response(conn, users,
          resource_type: "user",
          exclude: [:password_hash, :password_reset_token],
          page_info: %{
            page: page,
            per_page: per_page,
            total: total_count
          }
        )

      {:error, response} ->
        response
    end
  end

  @doc """
  GET /{org_slug}/api/users/:id

  Get a specific user by ID.
  Requires users:read scope.
  """
  def show(conn, %{"id" => id}) do
    case ensure_scope(conn, "users:read") do
      :ok ->
        organization = conn.assigns.current_organization

        case Accounts.get_user_in_organization(id, organization.id) do
          nil ->
            render_error_response(
              conn,
              :not_found,
              "resource_not_found",
              "User not found in organization"
            )

          user ->
            render_api_response(conn, user,
              resource_type: "user",
              exclude: [:password_hash, :password_reset_token]
            )
        end

      {:error, response} ->
        response
    end
  end

  @doc """
  POST /{org_slug}/api/users

  Create a new user in the current organization.
  Requires users:write scope and an organization administrator caller.
  Role and account status are not part of the create contract: the new user
  joins with the default role and an active account. Use the role endpoint
  and the `active` attribute of the update endpoint to change them.
  """
  def create(conn, %{"user" => user_params}) do
    with :ok <- ensure_scope(conn, "users:write"),
         :ok <- ensure_admin_actor(conn, "Only organization administrators may create users") do
      organization = conn.assigns.current_organization

      user_attrs =
        user_params
        |> Map.drop(["role", "active"])
        |> normalize_api_email_params()
        |> Map.put("organization_id", organization.id)

      case Accounts.create_user(user_attrs) do
        {:ok, user} ->
          # New users are created directly (not via invitation), so trigger the
          # email verification workflow so they can verify their address.
          user = Authify.Repo.preload(user, :emails)
          _ = Accounts.send_email_verification(user, User.get_primary_email(user))

          AuditHelper.log_user_created(conn, user, extra_metadata: %{"source" => "api"})

          render_api_response(conn, user,
            resource_type: "user",
            exclude: [:password_hash, :password_reset_token],
            status: :created
          )

        {:error, %Ecto.Changeset{} = changeset} ->
          render_validation_errors(conn, changeset)
      end
    else
      {:error, response} -> response
    end
  end

  def create(conn, _params) do
    with :ok <- ensure_scope(conn, "users:write"),
         :ok <- ensure_admin_actor(conn, "Only organization administrators may create users") do
      render_error_response(
        conn,
        :bad_request,
        "invalid_request",
        "Request must include user parameters"
      )
    else
      {:error, response} -> response
    end
  end

  @doc """
  PUT /{org_slug}/api/users/:id

  Update a user's profile information.
  Requires users:write scope. Organization administrators may update any
  user; other actors may only update their own profile. Account status
  (`active`) may only be changed by organization administrators, through the
  explicit enable/disable paths; nobody may disable their own account.
  """
  def update(conn, %{"id" => id, "user" => user_params}) do
    case ensure_scope(conn, "users:write") do
      :ok ->
        organization = conn.assigns.current_organization
        current_user = conn.assigns[:current_user]

        case Accounts.get_user_in_organization(id, organization.id) do
          nil ->
            render_error_response(
              conn,
              :not_found,
              "resource_not_found",
              "User not found in organization"
            )

          user ->
            admin? = admin_actor?(conn)
            self? = user.id == Map.get(current_user, :id)

            if admin? or self? do
              apply_user_update(conn, user, user_params, admin?, self?)
            else
              render_error_response(
                conn,
                :forbidden,
                "insufficient_permissions",
                "Only organization administrators may update other users"
              )
            end
        end

      {:error, response} ->
        response
    end
  end

  def update(conn, %{"id" => _id}) do
    with :ok <- ensure_scope(conn, "users:write"),
         :ok <- ensure_admin_actor(conn, "Only organization administrators may update users") do
      render_error_response(
        conn,
        :bad_request,
        "invalid_request",
        "Request must include user parameters"
      )
    else
      {:error, response} -> response
    end
  end

  # Profile fields go through the generic changeset, which refuses to cast
  # privileged fields. `active` is split out and applied through the explicit
  # enable/disable paths: only administrators may change account status, it
  # must be a strict boolean (anything else is a validation error rather than
  # a silent disable), and nobody may disable their own account.
  defp apply_user_update(conn, user, user_params, admin?, self?) do
    {status_params, profile_params} = Map.split(user_params, ["active"])

    # Non-administrators may not change account status; the attribute is
    # ignored like the other privileged fields.
    status_params = if admin?, do: status_params, else: %{}

    valid_statuses = [true, false, "true", "false"]

    cond do
      status_params == %{} ->
        finish_profile_update(conn, user, profile_params, nil)

      Map.has_key?(status_params, "active") and status_params["active"] in valid_statuses ->
        enable? = status_params["active"] in [true, "true"]

        if not enable? and self? do
          render_error_response(
            conn,
            :forbidden,
            "invalid_operation",
            "You cannot disable your own account"
          )
        else
          finish_profile_update(conn, user, profile_params, enable?)
        end

      Map.has_key?(status_params, "active") ->
        render_error_response(
          conn,
          :unprocessable_entity,
          "validation_failed",
          "The request data failed validation",
          %{"active" => ["is invalid"]}
        )
    end
  end

  defp finish_profile_update(conn, user, profile_params, enable?) do
    case update_profile_fields(conn, user, profile_params) do
      {:ok, updated_user} ->
        apply_account_status(conn, updated_user, enable?)

      {:error, response} ->
        response
    end
  end

  defp update_profile_fields(conn, user, profile_params) do
    normalized_params = normalize_api_email_params(profile_params)

    case Accounts.update_user(user, normalized_params) do
      {:ok, updated_user} ->
        AuditHelper.log_user_profile_update(conn, user, updated_user,
          extra_metadata: %{"source" => "api", "admin_update" => true}
        )

        {:ok, updated_user}

      {:error, %Ecto.Changeset{} = changeset} ->
        AuditHelper.log_user_profile_failure(conn, user, changeset,
          extra_metadata: %{"source" => "api", "admin_update" => true}
        )

        {:error, render_validation_errors(conn, changeset)}
    end
  end

  defp apply_account_status(conn, updated_user, nil) do
    render_api_response(conn, updated_user,
      resource_type: "user",
      exclude: [:password_hash, :password_reset_token]
    )
  end

  defp apply_account_status(conn, updated_user, enable?) do
    result =
      if enable? do
        Accounts.enable_user(updated_user)
      else
        Accounts.disable_user(updated_user)
      end

    case result do
      {:ok, user_with_status} ->
        AuditHelper.log_event_async(
          conn,
          if(enable?, do: :user_enabled, else: :user_disabled),
          "user",
          user_with_status.id,
          "success",
          %{"source" => "api", "admin_update" => true}
        )

        render_api_response(conn, user_with_status,
          resource_type: "user",
          exclude: [:password_hash, :password_reset_token]
        )

      {:error, %Ecto.Changeset{} = changeset} ->
        render_validation_errors(conn, changeset)
    end
  end

  @doc """
  DELETE /{org_slug}/api/users/:id

  Delete a user from the organization.
  Requires users:write scope and an organization administrator caller.
  """
  def delete(conn, %{"id" => id}) do
    with :ok <- ensure_scope(conn, "users:write"),
         :ok <- ensure_admin_actor(conn, "Only organization administrators may delete users") do
      organization = conn.assigns.current_organization
      current_user = conn.assigns.current_user

      case Accounts.get_user_in_organization(id, organization.id) do
        nil ->
          render_error_response(
            conn,
            :not_found,
            "resource_not_found",
            "User not found in organization"
          )

        user ->
          # Prevent self-deletion
          if user.id == current_user.id do
            render_error_response(
              conn,
              :forbidden,
              "invalid_operation",
              "You cannot delete your own account"
            )
          else
            # Preload emails for audit logging
            user = Authify.Repo.preload(user, :emails)

            case Accounts.delete_user(user) do
              {:ok, deleted_user} ->
                AuditHelper.log_user_deleted(conn, deleted_user,
                  extra_metadata: %{"source" => "api"}
                )

                conn |> put_status(:no_content) |> json(%{})

              {:error, %Ecto.Changeset{} = changeset} ->
                render_validation_errors(conn, changeset)
            end
          end
      end
    else
      {:error, response} -> response
    end
  end

  @doc """
  PUT /{org_slug}/api/users/:id/role

  Update a user's role in the organization.
  Requires users:write scope and an organization administrator caller.
  """
  def update_role(conn, %{"id" => id, "role" => role}) do
    with :ok <- ensure_scope(conn, "users:write"),
         :ok <-
           ensure_admin_actor(conn, "Only organization administrators may change user roles") do
      organization = conn.assigns.current_organization

      case Accounts.get_user_in_organization(id, organization.id) do
        nil ->
          render_error_response(
            conn,
            :not_found,
            "resource_not_found",
            "User not found in organization"
          )

        user ->
          cond do
            # Mirror the web application: an administrator may not strip
            # their own admin privileges.
            self_demotion?(conn, organization, user, role) ->
              render_error_response(
                conn,
                :forbidden,
                "invalid_operation",
                "You cannot demote yourself from admin privileges"
              )

            role in ["user", "admin"] ->
              old_role = user.role

              case Accounts.update_user_role(user, role) do
                {:ok, updated_user} ->
                  AuditHelper.log_role_assigned(conn, updated_user, old_role, role,
                    extra_metadata: %{"source" => "api"}
                  )

                  render_api_response(conn, updated_user,
                    resource_type: "user",
                    exclude: [:password_hash, :password_reset_token]
                  )

                {:error, changeset} ->
                  render_validation_errors(conn, changeset)
              end

            true ->
              render_error_response(
                conn,
                :unprocessable_entity,
                "validation_failed",
                "Invalid role specified",
                %{"role" => ["must be either 'user' or 'admin'"]}
              )
          end
      end
    else
      {:error, response} -> response
    end
  end

  def update_role(conn, %{"id" => _id}) do
    with :ok <- ensure_scope(conn, "users:write"),
         :ok <-
           ensure_admin_actor(conn, "Only organization administrators may change user roles") do
      render_error_response(
        conn,
        :bad_request,
        "invalid_request",
        "Request must include role parameter"
      )
    else
      {:error, response} -> response
    end
  end

  # An administrator may not strip their own admin privileges: the guard keeps
  # the last administrator of an organization from locking themselves out.
  # Application credentials have no user identity, so the guard never fires
  # for them.
  defp self_demotion?(conn, organization, target_user, new_role) do
    target_user.id == Map.get(conn.assigns[:current_user], :id) and
      target_user.organization_id == organization.id and
      target_user.role == "admin" and
      new_role == "user"
  end

  @doc """
  POST /{org_slug}/api/users/:id/verify_email

  Manually mark a user's primary email as verified.
  Requires users:write scope and an organization administrator caller.
  """
  def verify_email(conn, %{"id" => id}) do
    with :ok <- ensure_scope(conn, "users:write"),
         :ok <-
           ensure_admin_actor(conn, "Only organization administrators may verify user emails") do
      organization = conn.assigns.current_organization

      case Accounts.get_user_in_organization(id, organization.id) do
        nil ->
          render_error_response(
            conn,
            :not_found,
            "resource_not_found",
            "User not found in organization"
          )

        user ->
          case Accounts.verify_primary_email(user) do
            {:ok, verified_user} ->
              AuditHelper.log_event_async(
                conn,
                :user_updated,
                "user",
                verified_user.id,
                "success",
                %{
                  "source" => "api",
                  "admin_update" => true,
                  "target_user_email" => User.get_primary_email_value(verified_user),
                  "primary_email_verified" => true
                }
              )

              render_api_response(conn, verified_user,
                resource_type: "user",
                exclude: [:password_hash, :password_reset_token]
              )

            {:error, %Ecto.Changeset{} = changeset} ->
              render_validation_errors(conn, changeset)

            {:error, _reason} ->
              render_error_response(
                conn,
                :unprocessable_entity,
                "verification_failed",
                "Could not verify the user's primary email"
              )
          end
      end
    else
      {:error, response} -> response
    end
  end

  defp normalize_api_email_params(params) do
    case params do
      %{"email" => email_value} = p when is_binary(email_value) ->
        p
        |> Map.delete("email")
        |> Map.put("emails", [%{"value" => email_value, "primary" => true, "type" => "work"}])

      %{:email => email_value} = p when is_binary(email_value) ->
        p
        |> Map.delete(:email)
        |> Map.put(:emails, [%{"value" => email_value, "primary" => true, "type" => "work"}])

      other ->
        other
    end
  end

  @doc """
  GET /{org_slug}/api/users/:id/mfa

  Get MFA status for a user.
  Requires users:read scope.
  """
  def mfa_status(conn, %{"id" => id}) do
    case ensure_scope(conn, "users:read") do
      :ok ->
        organization = conn.assigns.current_organization

        case Accounts.get_user_in_organization(id, organization.id) do
          nil ->
            render_error_response(
              conn,
              :not_found,
              "resource_not_found",
              "User not found in organization"
            )

          user ->
            mfa_data = build_mfa_status(user)

            json(conn, %{
              data: %{
                id: user.id,
                type: "mfa_status",
                attributes: mfa_data
              },
              links: %{
                self: url(~p"/#{organization.slug}/api/users/#{user.id}/mfa")
              }
            })
        end

      {:error, response} ->
        response
    end
  end

  @doc """
  POST /{org_slug}/api/users/:id/mfa/unlock

  Unlock a user who is locked out from MFA.
  Requires users:write scope and an organization administrator caller.
  """
  def mfa_unlock(conn, %{"id" => id}) do
    with :ok <- ensure_scope(conn, "users:write"),
         :ok <- ensure_admin_actor(conn, "Only organization administrators may manage user MFA") do
      organization = conn.assigns.current_organization
      current_user = conn.assigns.current_user

      case Accounts.get_user_in_organization(id, organization.id) do
        nil ->
          render_error_response(
            conn,
            :not_found,
            "resource_not_found",
            "User not found in organization"
          )

        user ->
          {:ok, _unlocked_user} = Authify.MFA.unlock_user(user, current_user)

          AuditHelper.log_event_async(
            conn,
            :mfa_unlocked,
            "user",
            user.id,
            "success",
            %{"source" => "api", "target_user_email" => User.get_primary_email_value(user)}
          )

          json(conn, %{
            data: %{
              id: user.id,
              type: "mfa_unlock",
              attributes: %{
                message: "User MFA lockout has been removed"
              }
            },
            links: %{
              self: url(~p"/#{organization.slug}/api/users/#{user.id}/mfa"),
              user: url(~p"/#{organization.slug}/api/users/#{user.id}")
            }
          })
      end
    else
      {:error, response} -> response
    end
  end

  @doc """
  POST /{org_slug}/api/users/:id/mfa/reset

  Reset a user's MFA completely (disable TOTP, revoke devices, clear codes).
  Requires users:write scope and an organization administrator caller.
  """
  def mfa_reset(conn, %{"id" => id}) do
    with :ok <- ensure_scope(conn, "users:write"),
         :ok <- ensure_admin_actor(conn, "Only organization administrators may manage user MFA") do
      organization = conn.assigns.current_organization
      current_user = conn.assigns.current_user

      case Accounts.get_user_in_organization(id, organization.id) do
        nil ->
          render_error_response(
            conn,
            :not_found,
            "resource_not_found",
            "User not found in organization"
          )

        user ->
          {:ok, _reset_user} = Authify.MFA.admin_reset_totp(user, current_user)

          AuditHelper.log_event_async(
            conn,
            :mfa_reset,
            "user",
            user.id,
            "success",
            %{"source" => "api", "target_user_email" => User.get_primary_email_value(user)}
          )

          json(conn, %{
            data: %{
              id: user.id,
              type: "mfa_reset",
              attributes: %{
                message: "User MFA has been reset. They will need to set it up again."
              }
            },
            links: %{
              self: url(~p"/#{organization.slug}/api/users/#{user.id}/mfa"),
              user: url(~p"/#{organization.slug}/api/users/#{user.id}")
            }
          })
      end
    else
      {:error, response} -> response
    end
  end

  # Private helper to build MFA status
  defp build_mfa_status(user) do
    # Count WebAuthn credentials
    webauthn_credentials_count =
      user
      |> Authify.MFA.WebAuthn.list_credentials()
      |> length()

    if Accounts.User.totp_enabled?(user) do
      # Count backup codes
      backup_codes_count = Authify.MFA.backup_codes_count(user)

      # Count trusted devices
      trusted_devices_count =
        user
        |> Authify.MFA.list_trusted_devices()
        |> length()

      # Check for active lockout
      lockout_info =
        case Authify.MFA.check_lockout(user) do
          {:ok, :no_lockout} ->
            nil

          {:error, {:locked, locked_until}} ->
            %{
              locked: true,
              locked_until: DateTime.to_iso8601(locked_until)
            }
        end

      %{
        totp_enabled: true,
        totp_enabled_at: DateTime.to_iso8601(user.totp_enabled_at),
        backup_codes_count: backup_codes_count,
        trusted_devices_count: trusted_devices_count,
        webauthn_credentials_count: webauthn_credentials_count,
        lockout: lockout_info
      }
    else
      %{
        totp_enabled: false,
        totp_enabled_at: nil,
        backup_codes_count: 0,
        trusted_devices_count: 0,
        webauthn_credentials_count: webauthn_credentials_count,
        lockout: nil
      }
    end
  end
end
