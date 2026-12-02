defmodule AuthifyWeb.UsersController do
  use AuthifyWeb, :controller

  import Ecto.Query

  alias Authify.Accounts
  alias Authify.Accounts.User
  alias Authify.Invitations
  alias Authify.LocaleHelpers
  alias AuthifyWeb.Audit.Users, as: UsersAudit

  # Safely convert string to atom, only for known valid values
  defp safe_to_atom(string)
       when string in ~w(email first_name last_name role inserted_at updated_at name slug client_id entity_id acs_url description asc desc) do
    String.to_existing_atom(string)
  end

  defp safe_to_atom(string) when is_binary(string), do: :email
  defp safe_to_atom(value), do: value

  def index(conn, params) do
    user = conn.assigns.current_user
    organization = conn.assigns.current_organization

    # Parse filtering and sorting params
    sort = params["sort"] || "email"
    order = params["order"] || "asc"
    search = params["search"]
    role_filter = params["role"]
    status_filter = params["status"]

    filter_opts = [
      sort: safe_to_atom(sort),
      order: safe_to_atom(order),
      search: search,
      role: role_filter,
      status: status_filter
    ]

    if organization.slug == "authify-global" do
      # Global organization - show all global admins
      users = Accounts.list_global_admins() |> Authify.Repo.preload(:emails)

      render(conn, :index,
        user: user,
        organization: organization,
        users: users,
        user_count: length(users),
        is_global_view: true,
        sort: sort,
        order: order,
        search: search,
        role_filter: role_filter,
        status_filter: status_filter
      )
    else
      # Regular organization - show organization users with filtering
      users =
        Accounts.list_users_filtered(organization.id, filter_opts)
        |> Authify.Repo.preload(:emails)

      render(conn, :index,
        user: user,
        organization: organization,
        users: users,
        user_count: length(users),
        is_global_view: false,
        sort: sort,
        order: order,
        search: search,
        role_filter: role_filter,
        status_filter: status_filter
      )
    end
  end

  def show(conn, %{"id" => id}) do
    user = conn.assigns.current_user
    organization = conn.assigns.current_organization

    if organization.slug == "authify-global" do
      # Global organization - can view any user
      target_user = Accounts.get_user_globally!(id)
      # For global view, get invitations sent BY this user
      invitations = Invitations.list_invitations_by_inviter(target_user.id)

      render_user_show(conn, target_user, invitations, user, organization, true)
    else
      # Regular organization - can only view users in same organization
      target_user = Accounts.get_user!(id)
      # Verify user belongs to the current organization
      if Accounts.User.member_of?(target_user, organization.id) do
        # Get invitations sent BY this user
        invitations = Invitations.list_invitations_by_inviter(target_user.id)
        render_user_show(conn, target_user, invitations, user, organization, false)
      else
        conn
        |> put_status(:not_found)
        |> put_view(AuthifyWeb.ErrorHTML)
        |> render(:"404")
        |> halt()
      end
    end
  end

  defp render_user_show(
         conn,
         target_user,
         invitations,
         user,
         organization,
         is_global_view,
         custom_attribute_errors \\ []
       ) do
    # Load MFA data for admin view
    mfa_assigns = load_mfa_data(target_user)

    # Preload emails for target_user
    target_user =
      Authify.Repo.preload(target_user, [:emails, user_custom_attributes: :custom_attribute])

    primary_email = User.get_primary_email(target_user)

    custom_attributes = Accounts.list_custom_attributes(organization.id)
    custom_attribute_values = Accounts.user_custom_attribute_values(target_user)

    custom_attribute_errors =
      Enum.reduce(custom_attribute_errors, %{}, fn {name, message}, acc ->
        Map.put(acc, name, message)
      end)

    render(conn, :show,
      user: user,
      organization: organization,
      target_user: target_user,
      target_user_email: primary_email.value,
      target_user_email_verified: primary_email.verified_at != nil,
      invitations: invitations,
      is_global_view: is_global_view,
      custom_attributes: custom_attributes,
      custom_attribute_values: custom_attribute_values,
      custom_attribute_errors: custom_attribute_errors,
      backup_codes_count: mfa_assigns.backup_codes_count,
      trusted_devices_count: mfa_assigns.trusted_devices_count,
      lockout: mfa_assigns.lockout,
      webauthn_credentials_count: mfa_assigns.webauthn_credentials_count
    )
  end

  @doc """
  Updates a user's custom attribute values.

  `params` is a flat map of attribute name => value. The target user is scoped
  to the current organization (any user for the global organization).
  """
  def update_custom_attributes(conn, %{"id" => id, "custom_attribute" => values})
      when is_map(values) do
    organization = conn.assigns.current_organization

    target_user =
      if organization.slug == "authify-global" do
        Accounts.get_user_globally!(id)
      else
        user = Accounts.get_user!(id)

        if Accounts.User.member_of?(user, organization.id) do
          user
        else
          conn
          |> put_status(:not_found)
          |> put_view(AuthifyWeb.ErrorHTML)
          |> render(:"404")
          |> halt()
        end
      end

    case Accounts.update_user_custom_attributes(target_user, values) do
      {:ok, _values} ->
        conn
        |> put_flash(:info, "Custom attributes updated successfully.")
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/users/#{target_user.id}")

      {:error, errors} ->
        invitations = Invitations.list_invitations_by_inviter(target_user.id)

        conn
        |> put_flash(:error, "Could not update custom attributes. Please check the errors below.")
        |> render_user_show(
          target_user,
          invitations,
          conn.assigns.current_user,
          organization,
          organization.slug == "authify-global",
          errors
        )
    end
  end

  # Load MFA-related data for a user (covers both TOTP and WebAuthn)
  defp load_mfa_data(user) do
    totp_enabled = Authify.Accounts.User.totp_enabled?(user)
    webauthn_credentials_count = user |> Authify.MFA.WebAuthn.list_credentials() |> length()
    mfa_enabled = totp_enabled || webauthn_credentials_count > 0

    if mfa_enabled do
      backup_codes_count =
        if totp_enabled, do: Authify.MFA.backup_codes_count(user), else: nil

      trusted_devices_count =
        user
        |> Authify.MFA.list_trusted_devices()
        |> length()

      lockout =
        Authify.Repo.one(
          from l in Authify.MFA.TotpLockout,
            where:
              l.user_id == ^user.id and
                is_nil(l.unlocked_at) and
                l.locked_until > ^DateTime.utc_now(),
            order_by: [desc: l.locked_at],
            limit: 1
        )

      %{
        backup_codes_count: backup_codes_count,
        trusted_devices_count: trusted_devices_count,
        lockout: lockout,
        webauthn_credentials_count: webauthn_credentials_count
      }
    else
      %{
        backup_codes_count: nil,
        trusted_devices_count: nil,
        lockout: nil,
        webauthn_credentials_count: 0
      }
    end
  end

  # Global admin actions (only available when viewing global organization)
  def promote_to_global_admin(conn, %{"id" => id}) do
    organization = conn.assigns.current_organization

    if organization.slug != "authify-global" do
      conn
      |> put_flash(:error, "Access denied.")
      |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/users")
      |> halt()
    end

    target_user = Accounts.get_user_globally!(id)

    # Promote user to admin role
    case Accounts.update_user_role(target_user, "admin") do
      :ok ->
        conn
        |> put_flash(
          :info,
          "#{Accounts.User.full_name(target_user)} promoted to global admin successfully."
        )
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/users/#{target_user.id}")

      {:error, _changeset} ->
        conn
        |> put_flash(:error, "Could not promote user to global admin.")
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/users/#{target_user.id}")
    end
  end

  def demote_from_global_admin(conn, %{"id" => id}) do
    organization = conn.assigns.current_organization

    if organization.slug != "authify-global" do
      conn
      |> put_flash(:error, "Access denied.")
      |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/users")
      |> halt()
    end

    target_user = Accounts.get_user_globally!(id)

    # Cannot demote yourself
    if target_user.id == conn.assigns.current_user.id do
      conn
      |> put_flash(:error, "You cannot demote yourself.")
      |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/users/#{target_user.id}")
      |> halt()
    end

    # For now, we'll remove them from the global organization
    # In a real implementation, you might want to move them to a different organization
    case Accounts.remove_user_from_organization(target_user.id, organization.id) do
      :ok ->
        conn
        |> put_flash(:info, "#{Accounts.User.full_name(target_user)} removed from global admin.")
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/users")

      {:error, _reason} ->
        conn
        |> put_flash(:error, "Could not demote global admin.")
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/users/#{target_user.id}")
    end
  end

  def update_role(conn, %{"id" => id, "role" => new_role}) do
    organization = conn.assigns.current_organization

    target_user =
      if organization.slug == "authify-global" do
        Accounts.get_user_globally!(id)
      else
        user = Accounts.get_user!(id)
        # Verify user belongs to current organization
        if Accounts.User.member_of?(user, organization.id) do
          user
        else
          conn
          |> put_status(:not_found)
          |> put_view(AuthifyWeb.ErrorHTML)
          |> render(:"404")
          |> halt()
        end
      end

    # Prevent users from demoting themselves from admin to user
    if target_user.id == conn.assigns.current_user.id do
      if target_user.organization_id == organization.id && target_user.role == "admin" &&
           new_role == "user" do
        conn
        |> put_flash(:error, "You cannot demote yourself from admin privileges.")
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/users/#{target_user.id}")
        |> halt()
      end
    end

    case Accounts.update_user_role(target_user, new_role) do
      {:ok, updated_user} ->
        # Log role change
        log_audit_event(conn, :role_assigned, updated_user, %{
          target_user_email: User.get_primary_email_value(target_user),
          old_role: target_user.role,
          new_role: new_role
        })

        conn
        |> put_flash(
          :info,
          "#{Accounts.User.full_name(updated_user)}'s role updated to #{new_role}."
        )
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/users/#{updated_user.id}")

      {:error, _changeset} ->
        conn
        |> put_flash(:error, "Could not update user role.")
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/users/#{target_user.id}")
    end
  end

  def force_password_reset(conn, %{"id" => id}) do
    organization = conn.assigns.current_organization

    target_user =
      if organization.slug == "authify-global" do
        Accounts.get_user_globally!(id)
      else
        user = Accounts.get_user!(id)
        # Verify user belongs to current organization
        if Accounts.User.member_of?(user, organization.id) do
          user
        else
          conn
          |> put_status(:not_found)
          |> put_view(AuthifyWeb.ErrorHTML)
          |> render(:"404")
          |> halt()
        end
      end

    case Accounts.force_password_reset(target_user) do
      {:ok, _user} ->
        conn
        |> put_flash(
          :info,
          "Password reset initiated for #{Accounts.User.full_name(target_user)}."
        )
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/users/#{target_user.id}")

      {:error, _changeset} ->
        conn
        |> put_flash(:error, "Could not reset user password.")
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/users/#{target_user.id}")
    end
  end

  def disable_user(conn, %{"id" => id}) do
    organization = conn.assigns.current_organization

    target_user =
      if organization.slug == "authify-global" do
        Accounts.get_user_globally!(id)
      else
        user = Accounts.get_user_with_organizations!(id)
        # Verify user belongs to current organization
        if Accounts.User.member_of?(user, organization.id) do
          user
        else
          conn
          |> put_status(:not_found)
          |> put_view(AuthifyWeb.ErrorHTML)
          |> render(:"404")
          |> halt()

          # This return value won't be reached due to halt()
          nil
        end
      end

    # Prevent users from disabling themselves
    if target_user.id == conn.assigns.current_user.id do
      conn
      |> put_flash(:error, "You cannot disable your own account.")
      |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/users/#{target_user.id}")
      |> halt()
    end

    case Accounts.disable_user(target_user) do
      {:ok, disabled_user} ->
        # Log user disable
        log_audit_event(conn, :user_disabled, disabled_user, %{
          target_user_email: User.get_primary_email_value(target_user)
        })

        conn
        |> put_flash(:info, "#{Accounts.User.full_name(target_user)} has been disabled.")
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/users/#{target_user.id}")

      {:error, _changeset} ->
        conn
        |> put_flash(:error, "Could not disable user.")
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/users/#{target_user.id}")
    end
  end

  def enable_user(conn, %{"id" => id}) do
    organization = conn.assigns.current_organization

    if organization.slug == "authify-global" do
      target_user = Accounts.get_user_globally!(id)

      case Accounts.enable_user(target_user) do
        {:ok, enabled_user} ->
          # Log user enable
          log_audit_event(conn, :user_enabled, enabled_user, %{
            target_user_email: User.get_primary_email_value(target_user)
          })

          conn
          |> put_flash(:info, "#{Accounts.User.full_name(target_user)} has been enabled.")
          |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/users/#{target_user.id}")

        {:error, _changeset} ->
          conn
          |> put_flash(:error, "Could not enable user.")
          |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/users/#{target_user.id}")
      end
    else
      user = Accounts.get_user_with_organizations!(id)
      # For enable action, check organization membership without active status
      if user.organization_id == organization.id do
        case Accounts.enable_user(user) do
          {:ok, enabled_user} ->
            # Log user enable
            log_audit_event(conn, :user_enabled, enabled_user, %{
              target_user_email: User.get_primary_email_value(user)
            })

            conn
            |> put_flash(:info, "#{Accounts.User.full_name(user)} has been enabled.")
            |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/users/#{user.id}")

          {:error, _changeset} ->
            conn
            |> put_flash(:error, "Could not enable user.")
            |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/users/#{user.id}")
        end
      else
        conn
        |> put_status(:not_found)
        |> put_view(AuthifyWeb.ErrorHTML)
        |> render(:"404")
      end
    end
  end

  def new(conn, _params) do
    organization = conn.assigns.current_organization

    # Allow user creation in any organization, including global
    changeset = Accounts.change_user_form(%Accounts.User{})

    render(conn, :new,
      changeset: changeset,
      organization: organization,
      password_policy: Authify.PasswordPolicy.resolve(organization)
    )
  end

  def edit(conn, %{"id" => id}) do
    organization = conn.assigns.current_organization

    target_user =
      if organization.slug == "authify-global" do
        Accounts.get_user_globally!(id)
      else
        user = Accounts.get_user!(id)
        # Verify user belongs to current organization
        if Accounts.User.member_of?(user, organization.id) do
          user
        else
          conn
          |> put_status(:not_found)
          |> put_view(AuthifyWeb.ErrorHTML)
          |> render(:"404")
          |> halt()
        end
      end

    target_user = Authify.Repo.preload(target_user, :emails)
    changeset = Accounts.change_user_form(target_user)

    render_edit_form(conn, changeset, target_user, organization)
  end

  def update(conn, %{"id" => id, "user" => user_params}) do
    organization = conn.assigns.current_organization

    target_user =
      if organization.slug == "authify-global" do
        Accounts.get_user_globally!(id)
      else
        user = Accounts.get_user!(id)
        # Verify user belongs to current organization
        if Accounts.User.member_of?(user, organization.id) do
          user
        else
          conn
          |> put_status(:not_found)
          |> put_view(AuthifyWeb.ErrorHTML)
          |> render(:"404")
          |> halt()
        end
      end

    # Email management is handled through the dedicated email flows, not the
    # edit form; dropping the param prevents an accidental email replacement.
    user_params = Map.delete(user_params, "email")

    case Accounts.update_user(target_user, user_params) do
      {:ok, user} ->
        # Log user update
        log_audit_event(conn, :user_updated, user, %{
          updated_user_email: User.get_primary_email_value(user),
          updated_fields: Map.keys(user_params)
        })

        conn
        |> put_flash(:info, "#{Accounts.User.full_name(user)} has been updated successfully.")
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/users/#{user.id}")

      {:error, changeset} ->
        target_user = Authify.Repo.preload(target_user, :emails)

        render_edit_form(conn, changeset, target_user, organization)
    end
  end

  @doc """
  Manually marks a user's primary email as verified.

  Administrative override for cases where ownership of the address has been
  confirmed out-of-band, so it can be advertised as `email_verified` to OIDC
  clients without the token email flow.
  """
  def verify_primary_email(conn, %{"id" => id}) do
    organization = conn.assigns.current_organization

    case fetch_organization_user(conn, organization, id) do
      {:ok, target_user} ->
        case Accounts.verify_primary_email(target_user) do
          {:ok, user} ->
            log_audit_event(conn, :user_updated, user, %{
              updated_user_email: User.get_primary_email_value(user),
              updated_fields: [],
              primary_email_verified: true
            })

            conn
            |> put_flash(
              :info,
              "#{Accounts.User.full_name(user)}'s primary email has been marked as verified."
            )
            |> redirect(to: ~p"/#{organization.slug}/users/#{user.id}/edit")

          {:error, _reason} ->
            conn
            |> put_flash(:error, "Could not mark the primary email as verified.")
            |> redirect(to: ~p"/#{organization.slug}/users/#{target_user.id}/edit")
        end

      {:not_found, halted_conn} ->
        halted_conn
    end
  end

  # Renders the admin edit form with the assigns it expects.
  defp render_edit_form(conn, changeset, target_user, organization) do
    render(conn, :edit,
      changeset: changeset,
      user: target_user,
      primary_email: User.get_primary_email_value(target_user),
      primary_email_verified: User.primary_email_verified?(target_user),
      organization: organization,
      locale_options: LocaleHelpers.locale_options(),
      timezone_options: LocaleHelpers.timezone_options()
    )
  end

  # Resolves a user by id within the admin's current organization scope.
  # Global admins may target any user. Renders a 404 and returns the halted
  # connection when the user is outside the organization.
  defp fetch_organization_user(conn, organization, id) do
    if organization.slug == "authify-global" do
      {:ok, Accounts.get_user_globally!(id)}
    else
      user = Accounts.get_user!(id)

      if Accounts.User.member_of?(user, organization.id) do
        {:ok, user}
      else
        halted_conn =
          conn
          |> put_status(:not_found)
          |> put_view(AuthifyWeb.ErrorHTML)
          |> render(:"404")

        {:not_found, halted_conn}
      end
    end
  end

  # Private helper for audit logging to reduce repetition
  defp log_audit_event(conn, event_type, target_user, metadata) do
    UsersAudit.log_user_event(conn, event_type, target_user, metadata)
  end

  # Helper to normalize email params: convert "email" => value to "emails" => [...]
  defp normalize_email_params(params) do
    case params do
      %{"email" => email_value} = p when is_binary(email_value) ->
        p
        |> Map.delete("email")
        |> Map.put("emails", [%{"value" => email_value, "type" => "work", "primary" => true}])

      p ->
        p
    end
  end

  def create(conn, %{"user" => user_params}) do
    organization = conn.assigns.current_organization

    # Allow user creation in any organization, including global
    # Extract role from params, default to "user"
    role = Map.get(user_params, "role", "user")
    user_attrs = user_params |> Map.delete("role") |> normalize_email_params()

    case Accounts.create_user_and_send_verification(user_attrs, organization.id, role) do
      {:ok, user} ->
        # Log user creation
        log_audit_event(conn, :user_created, user, %{
          created_user_email: User.get_primary_email_value(user),
          created_user_role: role
        })

        conn
        |> put_flash(:info, "#{Accounts.User.full_name(user)} has been created successfully.")
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/users/#{user.id}")

      {:error, changeset} ->
        render(conn, :new,
          changeset: changeset,
          organization: organization,
          password_policy: Authify.PasswordPolicy.resolve(organization)
        )
    end
  end

  # MFA Management Actions
  def unlock_mfa(conn, %{"id" => id}) do
    organization = conn.assigns.current_organization
    current_user = conn.assigns.current_user

    case get_target_user_for_mfa_action(conn, id, organization) do
      {:ok, target_user} ->
        {:ok, _user} = Authify.MFA.unlock_user(target_user, current_user)

        # Log MFA unlock
        log_audit_event(conn, :mfa_unlocked, target_user, %{
          target_user_email: User.get_primary_email_value(target_user)
        })

        conn
        |> put_flash(:info, "#{Accounts.User.full_name(target_user)} has been unlocked.")
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/users/#{target_user.id}")

      {:error, conn} ->
        conn
    end
  end

  def reset_mfa(conn, %{"id" => id}) do
    organization = conn.assigns.current_organization
    current_user = conn.assigns.current_user

    case get_target_user_for_mfa_action(conn, id, organization) do
      {:ok, target_user} ->
        {:ok, _user} = Authify.MFA.admin_reset_mfa(target_user, current_user)

        # Log MFA reset
        log_audit_event(conn, :mfa_reset, target_user, %{
          target_user_email: User.get_primary_email_value(target_user)
        })

        conn
        |> put_flash(
          :info,
          "MFA has been reset for #{Accounts.User.full_name(target_user)}. They will need to set it up again."
        )
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/users/#{target_user.id}")

      {:error, conn} ->
        conn
    end
  end

  # Helper to get target user for MFA actions with proper organization checks
  defp get_target_user_for_mfa_action(conn, id, organization) do
    if organization.slug == "authify-global" do
      {:ok, Accounts.get_user_globally!(id)}
    else
      user = Accounts.get_user!(id)

      if Accounts.User.member_of?(user, organization.id) do
        {:ok, user}
      else
        halted_conn =
          conn
          |> put_status(:not_found)
          |> put_view(AuthifyWeb.ErrorHTML)
          |> render(:"404")
          |> halt()

        {:error, halted_conn}
      end
    end
  end
end
