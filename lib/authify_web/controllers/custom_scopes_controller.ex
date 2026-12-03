defmodule AuthifyWeb.CustomScopesController do
  use AuthifyWeb, :controller

  alias Authify.Accounts

  def index(conn, _params) do
    user = conn.assigns.current_user
    organization = conn.assigns.current_organization

    definitions = Accounts.list_custom_scopes(organization.id)

    render(conn, :index,
      user: user,
      organization: organization,
      definitions: definitions,
      page_title: "Custom Scopes"
    )
  end

  def new(conn, _params) do
    user = conn.assigns.current_user
    organization = conn.assigns.current_organization

    render(conn, :new,
      user: user,
      organization: organization,
      changeset: Authify.Accounts.CustomScope.changeset(%Authify.Accounts.CustomScope{}, %{}),
      params: %{},
      page_title: "New Custom Scope"
    )
  end

  def create(conn, %{"custom_scope" => params}) do
    organization = conn.assigns.current_organization

    case Accounts.create_custom_scope(organization.id, params) do
      {:ok, _definition} ->
        conn
        |> put_flash(:info, "Custom scope created successfully.")
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/settings/custom-scopes")

      {:error, %Ecto.Changeset{} = changeset} ->
        conn
        |> put_flash(:error, "Could not create custom scope. Please check the errors below.")
        |> render(:new,
          user: conn.assigns.current_user,
          organization: organization,
          changeset: changeset,
          params: params,
          page_title: "New Custom Scope"
        )
    end
  end

  def edit(conn, %{"id" => id}) do
    user = conn.assigns.current_user
    organization = conn.assigns.current_organization

    definition = Accounts.get_custom_scope!(id, organization.id)

    render(conn, :edit,
      user: user,
      organization: organization,
      definition: definition,
      changeset: Authify.Accounts.CustomScope.changeset(definition, %{}),
      params: definition_to_params(definition),
      page_title: "Edit Custom Scope"
    )
  end

  # Converts a definition to the flat params map used to pre-fill the form.
  defp definition_to_params(definition) do
    %{
      "name" => definition.name,
      "description" => definition.description
    }
  end

  def update(conn, %{"id" => id, "custom_scope" => params}) do
    organization = conn.assigns.current_organization

    definition = Accounts.get_custom_scope!(id, organization.id)

    case Accounts.update_custom_scope(definition, params) do
      {:ok, _definition} ->
        conn
        |> put_flash(:info, "Custom scope updated successfully.")
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/settings/custom-scopes")

      {:error, %Ecto.Changeset{} = changeset} ->
        conn
        |> put_flash(:error, "Could not update custom scope. Please check the errors below.")
        |> render(:edit,
          user: conn.assigns.current_user,
          organization: organization,
          definition: definition,
          changeset: changeset,
          params: params,
          page_title: "Edit Custom Scope"
        )
    end
  end

  def delete(conn, %{"id" => id}) do
    organization = conn.assigns.current_organization

    definition = Accounts.get_custom_scope!(id, organization.id)

    case Accounts.delete_custom_scope(definition) do
      {:ok, _} ->
        conn
        |> put_flash(:info, "Custom scope deleted successfully.")
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/settings/custom-scopes")

      {:error, _} ->
        conn
        |> put_flash(:error, "Could not delete custom scope.")
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/settings/custom-scopes")
    end
  end
end
