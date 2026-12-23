defmodule AuthifyWeb.API.InvitationsController do
  use AuthifyWeb.API.BaseController

  alias Authify.Configurations
  alias Authify.Invitations
  alias AuthifyWeb.Helpers.AuditHelper

  @doc """
  GET /{org_slug}/api/invitations

  List invitations in the current organization with pagination.
  Requires invitations:read scope.
  """
  def index(conn, params) do
    case ensure_scope(conn, "invitations:read") do
      :ok ->
        organization = conn.assigns.current_organization

        {page, per_page} =
          AuthifyWeb.Controllers.Shared.ResourceHelpers.parse_api_pagination(params)

        # Get all invitations for the organization
        invitations = Invitations.list_invitations(organization.id)

        # Apply filtering if requested
        filtered_invitations =
          case params["status"] do
            "pending" -> Enum.filter(invitations, &Authify.Accounts.Invitation.pending?/1)
            "accepted" -> Enum.filter(invitations, &Authify.Accounts.Invitation.accepted?/1)
            "expired" -> Enum.filter(invitations, &Authify.Accounts.Invitation.expired?/1)
            _ -> invitations
          end

        # Apply pagination
        offset = (page - 1) * per_page

        paginated_invitations =
          filtered_invitations
          |> Enum.drop(offset)
          |> Enum.take(per_page)

        total_count = length(filtered_invitations)

        render_collection_response(conn, paginated_invitations,
          resource_type: "invitation",
          exclude: [:token],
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
  GET /{org_slug}/api/invitations/:id

  Returns the specified invitation.
  """
  def show(conn, %{"id" => id}) do
    case ensure_scope(conn, "invitations:read") do
      :ok ->
        organization = conn.assigns.current_organization

        try do
          invitation = Invitations.get_invitation!(id)

          # Ensure invitation belongs to current organization
          if invitation.organization_id == organization.id do
            render_api_response(conn, invitation,
              resource_type: "invitation",
              exclude: [:token]
            )
          else
            render_error_response(
              conn,
              :not_found,
              "resource_not_found",
              "Invitation not found in organization"
            )
          end
        rescue
          Ecto.NoResultsError ->
            render_error_response(
              conn,
              :not_found,
              "resource_not_found",
              "Invitation not found in organization"
            )
        end

      {:error, response} ->
        response
    end
  end

  @doc """
  POST /{org_slug}/api/invitations

  Creates and sends a new invitation.
  """
  # Invitations are an administrative action (the web application restricts
  # them to organization administrators), so the caller must be an
  # administrator actor in addition to holding the invitations:write scope.
  def create(conn, %{"invitation" => invitation_params}) do
    with :ok <- ensure_scope(conn, "invitations:write"),
         :ok <-
           ensure_admin_actor(conn, "Only organization administrators may create invitations") do
      organization = conn.assigns.current_organization
      current_user = conn.assigns.current_user

      if Configurations.allow_invitations?(organization) do
        invitation_params_with_org =
          invitation_params
          |> Map.put("organization_id", organization.id)

        case Invitations.create_invitation_and_send_email(
               invitation_params_with_org,
               current_user
             ) do
          {:ok, invitation} ->
            AuditHelper.log_invitation_sent(conn, invitation,
              extra_metadata: %{"source" => "api"}
            )

            render_api_response(conn, invitation,
              resource_type: "invitation",
              exclude: [:token],
              status: :created
            )

          {:error, %Ecto.Changeset{} = changeset} ->
            AuditHelper.log_invitation_send_failure(conn, changeset,
              invitation_changeset: changeset,
              extra_metadata: %{"source" => "api"}
            )

            render_validation_errors(conn, changeset)
        end
      else
        render_error_response(
          conn,
          :forbidden,
          "invitations_disabled",
          "Invitations are not enabled for this organization"
        )
      end
    else
      {:error, response} -> response
    end
  end

  def create(conn, _params) do
    with :ok <- ensure_scope(conn, "invitations:write"),
         :ok <-
           ensure_admin_actor(conn, "Only organization administrators may create invitations") do
      render_error_response(
        conn,
        :bad_request,
        "invalid_request",
        "Request must include invitation parameters"
      )
    else
      {:error, response} -> response
    end
  end

  @doc """
  PUT /{org_slug}/api/invitations/:id

  Updates the specified invitation.
  """
  def update(conn, %{"id" => id, "invitation" => invitation_params}) do
    with :ok <- ensure_scope(conn, "invitations:write"),
         :ok <-
           ensure_admin_actor(conn, "Only organization administrators may update invitations") do
      organization = conn.assigns.current_organization

      try do
        invitation = Invitations.get_invitation!(id)

        # Ensure invitation belongs to current organization
        if invitation.organization_id == organization.id do
          case Invitations.update_invitation(invitation, invitation_params) do
            {:ok, updated_invitation} ->
              render_api_response(conn, updated_invitation,
                resource_type: "invitation",
                exclude: [:token]
              )

            {:error, %Ecto.Changeset{} = changeset} ->
              render_validation_errors(conn, changeset)
          end
        else
          render_error_response(
            conn,
            :not_found,
            "resource_not_found",
            "Invitation not found in organization"
          )
        end
      rescue
        Ecto.NoResultsError ->
          render_error_response(
            conn,
            :not_found,
            "resource_not_found",
            "Invitation not found in organization"
          )
      end
    else
      {:error, response} -> response
    end
  end

  def update(conn, %{"id" => _id}) do
    with :ok <- ensure_scope(conn, "invitations:write"),
         :ok <-
           ensure_admin_actor(conn, "Only organization administrators may update invitations") do
      render_error_response(
        conn,
        :bad_request,
        "invalid_request",
        "Request must include invitation parameters"
      )
    else
      {:error, response} -> response
    end
  end

  @doc """
  DELETE /{org_slug}/api/invitations/:id

  Delete/cancel an invitation from the organization.
  Requires invitations:write scope and an administrator actor.
  """
  def delete(conn, %{"id" => id}) do
    with :ok <- ensure_scope(conn, "invitations:write"),
         :ok <-
           ensure_admin_actor(conn, "Only organization administrators may delete invitations") do
      organization = conn.assigns.current_organization

      try do
        invitation = Invitations.get_invitation!(id)

        # Ensure invitation belongs to current organization
        if invitation.organization_id == organization.id do
          case Invitations.delete_invitation(invitation) do
            {:ok, deleted_invitation} ->
              AuditHelper.log_invitation_revoked(conn, deleted_invitation,
                extra_metadata: %{"source" => "api"}
              )

              conn |> put_status(:no_content) |> json(%{})

            {:error, %Ecto.Changeset{} = changeset} ->
              render_validation_errors(conn, changeset)
          end
        else
          render_error_response(
            conn,
            :not_found,
            "resource_not_found",
            "Invitation not found in organization"
          )
        end
      rescue
        Ecto.NoResultsError ->
          render_error_response(
            conn,
            :not_found,
            "resource_not_found",
            "Invitation not found in organization"
          )
      end
    else
      {:error, response} -> response
    end
  end
end
