defmodule AuthifyWeb.ProfileController do
  use AuthifyWeb, :controller
  import Phoenix.Component, only: [to_form: 1]

  alias Authify.Accounts
  alias Authify.Accounts.{PersonalAccessToken, User, UserEmail}
  alias Authify.OAuth
  alias Authify.PersonalAccessTokens
  alias AuthifyWeb.Helpers.AuditHelper

  def show(conn, _params) do
    current_user = conn.assigns.current_user |> Authify.Repo.preload(:emails)
    organization = conn.assigns.current_organization
    primary_email = User.get_primary_email(current_user)

    render(conn, :show,
      user: current_user,
      user_email: primary_email.value,
      user_email_verified: primary_email.verified_at != nil,
      user_email_verified_at: primary_email.verified_at,
      organization: organization
    )
  end

  def edit(conn, _params) do
    current_user = conn.assigns.current_user
    organization = conn.assigns.current_organization
    changeset = Accounts.change_user_form(current_user)

    render_edit(conn, changeset, current_user, organization)
  end

  # Shared render for the edit page: loads the self-service custom attribute
  # definitions and the user's stored values so the form can be pre-filled.
  defp render_edit(conn, changeset, current_user, organization, custom_attribute_errors \\ []) do
    current_user =
      Authify.Repo.preload(current_user, [:emails, user_custom_attributes: :custom_attribute])

    self_service_attributes =
      organization.id
      |> Accounts.list_custom_attributes()
      |> Enum.filter(& &1.self_service)

    custom_attribute_values = Accounts.user_custom_attribute_values(current_user)

    custom_attribute_errors =
      Enum.reduce(custom_attribute_errors, %{}, fn {name, message}, acc ->
        Map.put(acc, name, message)
      end)

    render(conn, :edit,
      user: current_user,
      organization: organization,
      changeset: changeset,
      locale_options: Authify.LocaleHelpers.locale_options(),
      timezone_options: Authify.LocaleHelpers.timezone_options(),
      self_service_attributes: self_service_attributes,
      custom_attribute_values: custom_attribute_values,
      custom_attribute_errors: custom_attribute_errors
    )
  end

  def update(conn, %{"user" => user_params}) do
    current_user = conn.assigns.current_user
    organization = conn.assigns.current_organization

    case Accounts.update_user_profile(current_user, user_params) do
      {:ok, updated_user} ->
        AuditHelper.log_user_profile_update(conn, current_user, updated_user,
          extra_metadata: %{"source" => "web"}
        )

        conn
        |> put_flash(:info, "Profile updated successfully.")
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/profile")

      {:error, %Ecto.Changeset{} = changeset} ->
        AuditHelper.log_user_profile_failure(conn, current_user, changeset,
          extra_metadata: %{"source" => "web"}
        )

        render_edit(conn, changeset, current_user, organization)
    end
  end

  @doc """
  Updates the current user's self-service custom attribute values.

  Only definitions marked `self_service` are editable here. `params` is a flat
  map of attribute name => value. Required definitions must still have values
  after the update.
  """
  def update_custom_attributes(conn, %{"custom_attribute" => values}) when is_map(values) do
    current_user = conn.assigns.current_user
    organization = conn.assigns.current_organization

    # Only self-service attributes are editable by the user; silently drop
    # any other names that were submitted.
    self_service_names =
      organization.id
      |> Accounts.list_custom_attributes()
      |> Enum.filter(& &1.self_service)
      |> MapSet.new(& &1.name)

    values = Map.take(values, MapSet.to_list(self_service_names))

    case Accounts.update_user_custom_attributes(current_user, values) do
      {:ok, _values} ->
        conn
        |> put_flash(:info, "Custom attributes updated successfully.")
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/profile")

      {:error, errors} ->
        changeset = Accounts.change_user_form(current_user)

        conn
        |> put_flash(:error, "Could not update custom attributes. Please check the errors below.")
        |> render_edit(changeset, current_user, organization, errors)
    end
  end

  def edit_password(conn, _params) do
    current_user = conn.assigns.current_user
    organization = conn.assigns.current_organization
    changeset = Accounts.change_user_password(current_user)

    render(conn, :edit_password,
      user: current_user,
      organization: organization,
      changeset: changeset,
      password_policy: Authify.PasswordPolicy.resolve(organization)
    )
  end

  def update_password(conn, %{"user" => password_params}) do
    current_user = conn.assigns.current_user
    organization = conn.assigns.current_organization

    # Verify current password
    if password_params["current_password"] &&
         Accounts.User.valid_password?(current_user, password_params["current_password"]) do
      case Accounts.update_user_password(current_user, password_params) do
        {:ok, updated_user} ->
          AuditHelper.log_password_change(conn, updated_user,
            extra_metadata: %{"source" => "web", "method" => "self_service"}
          )

          # Changing the password bumps the session version, which revokes all
          # prior tokens (including the current one). Re-issue a token for the
          # updated user so this session stays signed in while others do not.
          conn
          |> Authify.Guardian.Plug.sign_in(updated_user)
          |> put_flash(:info, "Password updated successfully.")
          |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/profile")

        {:error, %Ecto.Changeset{} = changeset} ->
          AuditHelper.log_password_change_failure(conn, current_user, changeset,
            extra_metadata: %{"source" => "web", "method" => "self_service"}
          )

          render(conn, :edit_password,
            user: current_user,
            organization: organization,
            changeset: changeset,
            password_policy: Authify.PasswordPolicy.resolve(organization)
          )
      end
    else
      changeset =
        current_user
        |> Accounts.change_user_password(password_params)
        |> Ecto.Changeset.add_error(:current_password, "is invalid")

      AuditHelper.log_password_change_failure(conn, current_user, changeset,
        extra_metadata: %{"source" => "web", "method" => "self_service"}
      )

      render(conn, :edit_password,
        user: current_user,
        organization: organization,
        changeset: changeset,
        password_policy: Authify.PasswordPolicy.resolve(organization)
      )
    end
  end

  def resend_verification(conn, _params) do
    current_user = conn.assigns.current_user |> Authify.Repo.preload([:organization, :emails])
    primary_email = User.get_primary_email(current_user)

    if primary_email.verified_at do
      handle_already_verified(conn, current_user)
    else
      send_verification_email(conn, current_user, primary_email)
    end
  end

  defp handle_already_verified(conn, current_user) do
    AuditHelper.log_email_verification_resend_failure(
      conn,
      current_user,
      "already_verified",
      extra_metadata: %{"source" => "web"}
    )

    conn
    |> put_flash(:info, "Your email is already verified.")
    |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/profile")
  end

  defp send_verification_email(conn, current_user, primary_email) do
    case Accounts.generate_email_verification_token(primary_email) do
      {:ok, updated_email, plaintext_token} ->
        handle_verification_token_generated(conn, current_user, updated_email, plaintext_token)

      {:error, changeset} ->
        handle_token_generation_error(conn, current_user, primary_email, changeset)
    end
  end

  defp handle_verification_token_generated(conn, current_user, updated_email, plaintext_token) do
    verification_url =
      Accounts.build_email_verification_url(current_user.organization, plaintext_token)

    case Authify.Email.send_email_verification_email(current_user, verification_url) do
      {:ok, _metadata} ->
        handle_email_sent_successfully(conn, current_user, updated_email)

      {:error, reason} ->
        handle_email_send_error(conn, current_user, reason)
    end
  end

  defp handle_email_sent_successfully(conn, current_user, updated_email) do
    require Logger

    Logger.info("Email verification resent to #{User.get_primary_email_value(current_user)}")

    AuditHelper.log_email_verification_resent(conn, current_user,
      extra_metadata: %{"source" => "web", "email" => updated_email.value}
    )

    conn
    |> put_flash(
      :info,
      "Verification email sent! Please check your inbox and click the verification link."
    )
    |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/profile")
  end

  defp handle_email_send_error(conn, current_user, reason) do
    require Logger
    Logger.error("Failed to send verification email: #{inspect(reason)}")

    AuditHelper.log_email_verification_resend_failure(
      conn,
      current_user,
      "email_send_failed",
      extra_metadata: %{"source" => "web", "email_error" => inspect(reason)}
    )

    conn
    |> put_flash(:error, "Unable to send verification email. Please try again later.")
    |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/profile")
  end

  defp handle_token_generation_error(conn, current_user, primary_email, changeset) do
    AuditHelper.log_email_verification_resend_failure(
      conn,
      current_user,
      "token_generation_failed",
      errors: changeset,
      extra_metadata: %{
        "source" => "web",
        "email_id" => primary_email.id
      }
    )

    conn
    |> put_flash(:error, "Unable to generate verification token. Please try again.")
    |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/profile")
  end

  # Email management actions

  def emails(conn, _params) do
    current_user = conn.assigns.current_user |> Authify.Repo.preload(:emails)
    organization = conn.assigns.current_organization
    changeset = UserEmail.nested_changeset(%UserEmail{}, %{})

    render(conn, :emails,
      user: current_user,
      emails: current_user.emails,
      organization: organization,
      changeset: changeset
    )
  end

  def add_email(conn, %{"user_email" => email_params}) do
    current_user = conn.assigns.current_user |> Authify.Repo.preload(:emails)
    organization = conn.assigns.current_organization

    # Normalize params - convert string keys to atom keys for the changeset
    email_attrs = %{
      "value" => email_params["value"],
      "type" => email_params["type"] || "work"
    }

    case Accounts.add_email_to_user(current_user, email_attrs) do
      {:ok, new_email} ->
        # Send verification email for the new address
        user_with_org = Authify.Repo.preload(current_user, :organization)
        Accounts.send_email_verification(user_with_org, new_email)

        AuditHelper.log_email_added(conn, current_user, new_email,
          extra_metadata: %{"source" => "web"}
        )

        conn
        |> put_flash(
          :info,
          "Email address added. Please check your inbox for a verification link."
        )
        |> redirect(to: ~p"/#{organization.slug}/profile/emails")

      {:error, %Ecto.Changeset{} = changeset} ->
        updated_user = Authify.Repo.preload(current_user, :emails)

        render(conn, :emails,
          user: updated_user,
          emails: updated_user.emails,
          organization: organization,
          changeset: changeset
        )
    end
  end

  def delete_email(conn, %{"id" => id}) do
    current_user = conn.assigns.current_user |> Authify.Repo.preload(:emails)
    organization = conn.assigns.current_organization
    email_id = String.to_integer(id)

    case Accounts.delete_email(current_user, email_id) do
      {:ok, deleted_email} ->
        AuditHelper.log_email_deleted(conn, current_user, deleted_email,
          extra_metadata: %{"source" => "web"}
        )

        conn
        |> put_flash(:info, "Email address removed.")
        |> redirect(to: ~p"/#{organization.slug}/profile/emails")

      {:error, :email_not_found} ->
        conn
        |> put_flash(:error, "Email address not found.")
        |> redirect(to: ~p"/#{organization.slug}/profile/emails")

      {:error, :cannot_delete_primary} ->
        conn
        |> put_flash(
          :error,
          "Cannot delete your primary email address. Set another email as primary first."
        )
        |> redirect(to: ~p"/#{organization.slug}/profile/emails")
    end
  end

  def set_primary_email(conn, %{"id" => id}) do
    current_user = conn.assigns.current_user |> Authify.Repo.preload(:emails)
    organization = conn.assigns.current_organization
    email_id = String.to_integer(id)

    # Find the email to check if it's verified
    email = Enum.find(current_user.emails, &(&1.id == email_id))

    cond do
      is_nil(email) ->
        conn
        |> put_flash(:error, "Email address not found.")
        |> redirect(to: ~p"/#{organization.slug}/profile/emails")

      is_nil(email.verified_at) ->
        conn
        |> put_flash(:error, "Only verified email addresses can be set as primary.")
        |> redirect(to: ~p"/#{organization.slug}/profile/emails")

      true ->
        case Accounts.set_primary_email(current_user, email_id) do
          {:ok, _updated_user} ->
            AuditHelper.log_primary_email_changed(conn, current_user, email,
              extra_metadata: %{"source" => "web"}
            )

            conn
            |> put_flash(:info, "Primary email updated to #{email.value}.")
            |> redirect(to: ~p"/#{organization.slug}/profile/emails")

          {:error, :email_not_found} ->
            conn
            |> put_flash(:error, "Email address not found.")
            |> redirect(to: ~p"/#{organization.slug}/profile/emails")
        end
    end
  end

  def resend_email_verification(conn, %{"id" => id}) do
    current_user = conn.assigns.current_user |> Authify.Repo.preload([:emails, :organization])
    organization = conn.assigns.current_organization
    email_id = String.to_integer(id)

    email = Enum.find(current_user.emails, &(&1.id == email_id))

    cond do
      is_nil(email) ->
        conn
        |> put_flash(:error, "Email address not found.")
        |> redirect(to: ~p"/#{organization.slug}/profile/emails")

      email.verified_at != nil ->
        conn
        |> put_flash(:info, "This email address is already verified.")
        |> redirect(to: ~p"/#{organization.slug}/profile/emails")

      true ->
        case Accounts.send_email_verification(current_user, email) do
          {:ok, _updated_email} ->
            AuditHelper.log_email_verification_resent(conn, current_user,
              extra_metadata: %{"source" => "web", "email" => email.value}
            )

            conn
            |> put_flash(:info, "Verification email sent to #{email.value}.")
            |> redirect(to: ~p"/#{organization.slug}/profile/emails")

          {:error, _reason} ->
            conn
            |> put_flash(:error, "Unable to send verification email. Please try again later.")
            |> redirect(to: ~p"/#{organization.slug}/profile/emails")
        end
    end
  end

  # Personal Access Token actions

  def personal_access_tokens(conn, _params) do
    current_user = conn.assigns.current_user
    organization = conn.assigns.current_organization

    personal_access_tokens = PersonalAccessTokens.list_personal_access_tokens(current_user)

    render(conn, :personal_access_tokens,
      user: current_user,
      organization: organization,
      personal_access_tokens: personal_access_tokens,
      allowed_pat_scopes: PersonalAccessTokens.allowed_creation_scopes(current_user),
      form: to_form(PersonalAccessTokens.change_personal_access_token(%PersonalAccessToken{}))
    )
  end

  def create_personal_access_token(conn, %{"personal_access_token" => pat_params}) do
    current_user = conn.assigns.current_user
    organization = conn.assigns.current_organization

    # A token may only grant scopes its creator is entitled to; otherwise any
    # user could mint a token with privileges beyond their own role.
    case PersonalAccessTokens.check_creation_scopes(
           current_user,
           requested_pat_scopes(pat_params)
         ) do
      :ok ->
        do_create_personal_access_token(conn, current_user, organization, pat_params)

      {:error, unauthorized_scopes} ->
        conn
        |> put_flash(
          :error,
          "Your account is not permitted to grant the following scopes: #{Enum.join(unauthorized_scopes, ", ")}."
        )
        |> redirect(to: ~p"/#{organization.slug}/profile/personal-access-tokens")
    end
  end

  defp do_create_personal_access_token(conn, current_user, organization, pat_params) do
    case PersonalAccessTokens.create_personal_access_token(current_user, organization, pat_params) do
      {:ok, pat} ->
        pat = Authify.Repo.preload(pat, :scopes)

        AuditHelper.log_personal_access_token_event(conn, :personal_access_token_created, pat,
          extra_metadata: %{"source" => "web"}
        )

        conn
        |> put_flash(
          :info,
          "Personal access token created successfully. Make sure to copy it now - you won't be able to see it again!"
        )
        # Special flash for showing the token once
        |> put_flash(:token, pat.plaintext_token)
        |> redirect(
          to: ~p"/#{conn.assigns.current_organization.slug}/profile/personal-access-tokens"
        )

      {:error, %Ecto.Changeset{} = changeset} ->
        AuditHelper.log_personal_access_token_failure(
          conn,
          :personal_access_token_created,
          changeset,
          extra_metadata: %{"source" => "web"}
        )

        personal_access_tokens = PersonalAccessTokens.list_personal_access_tokens(current_user)

        render(conn, :personal_access_tokens,
          user: current_user,
          organization: organization,
          personal_access_tokens: personal_access_tokens,
          allowed_pat_scopes: PersonalAccessTokens.allowed_creation_scopes(current_user),
          form: to_form(changeset)
        )
    end
  end

  # Extracts the requested scopes from PAT params, which may arrive as a list
  # (form checkboxes) or a space-separated string (legacy/API clients).
  defp requested_pat_scopes(params) do
    case params["scopes"] do
      scopes when is_list(scopes) ->
        Enum.reject(scopes, &(&1 in [nil, ""]))

      scopes when is_binary(scopes) ->
        scopes |> String.split(" ") |> Enum.reject(&(&1 == ""))

      _ ->
        []
    end
  end

  def delete_personal_access_token(conn, %{"id" => id}) do
    current_user = conn.assigns.current_user

    pat =
      PersonalAccessTokens.get_personal_access_token!(id, current_user)
      |> Authify.Repo.preload(:scopes)

    case PersonalAccessTokens.delete_personal_access_token(pat) do
      {:ok, deleted_pat} ->
        AuditHelper.log_personal_access_token_event(
          conn,
          :personal_access_token_deleted,
          deleted_pat,
          extra_metadata: %{"source" => "web"}
        )

        conn
        |> put_flash(:info, "Personal access token deleted successfully.")
        |> redirect(
          to: ~p"/#{conn.assigns.current_organization.slug}/profile/personal-access-tokens"
        )

      {:error, changeset} ->
        AuditHelper.log_personal_access_token_failure(
          conn,
          :personal_access_token_deleted,
          changeset,
          personal_access_token: pat,
          extra_metadata: %{"source" => "web"}
        )

        conn
        |> put_flash(:error, "Unable to delete personal access token.")
        |> redirect(
          to: ~p"/#{conn.assigns.current_organization.slug}/profile/personal-access-tokens"
        )
    end
  end

  # OAuth consent/authorization management actions

  def authorized_applications(conn, _params) do
    current_user = conn.assigns.current_user
    organization = conn.assigns.current_organization

    grants = OAuth.list_user_grants(current_user)

    render(conn, :authorized_applications,
      user: current_user,
      organization: organization,
      grants: grants
    )
  end

  def revoke_authorization(conn, %{"id" => id}) do
    current_user = conn.assigns.current_user
    organization = conn.assigns.current_organization
    grant_id = String.to_integer(id)

    grant = OAuth.get_user_grant!(grant_id, current_user)

    case OAuth.revoke_user_grant(grant) do
      {:ok, revoked_grant} ->
        AuditHelper.log_event_async(
          conn,
          :oauth_authorization_revoked,
          "oauth_user_grant",
          revoked_grant.id,
          "success",
          %{
            application_id: revoked_grant.application_id,
            application_name: revoked_grant.application.name,
            scopes: revoked_grant.scopes
          }
        )

        conn
        |> put_flash(:info, "Authorization for \"#{grant.application.name}\" has been revoked.")
        |> redirect(to: ~p"/#{organization.slug}/profile/authorized-applications")

      {:error, _changeset} ->
        conn
        |> put_flash(:error, "Unable to revoke authorization. Please try again.")
        |> redirect(to: ~p"/#{organization.slug}/profile/authorized-applications")
    end
  end
end
