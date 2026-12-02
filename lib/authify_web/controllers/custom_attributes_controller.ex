defmodule AuthifyWeb.CustomAttributesController do
  use AuthifyWeb, :controller

  alias Authify.Accounts

  def index(conn, _params) do
    user = conn.assigns.current_user
    organization = conn.assigns.current_organization

    definitions = Accounts.list_custom_attributes(organization.id)

    render(conn, :index,
      user: user,
      organization: organization,
      definitions: definitions,
      page_title: "Custom Attributes"
    )
  end

  def new(conn, _params) do
    user = conn.assigns.current_user
    organization = conn.assigns.current_organization

    render(conn, :new,
      user: user,
      organization: organization,
      changeset:
        Authify.Accounts.CustomAttribute.changeset(%Authify.Accounts.CustomAttribute{}, %{}),
      params: %{},
      page_title: "New Custom Attribute"
    )
  end

  def create(conn, %{"custom_attribute" => params}) do
    organization = conn.assigns.current_organization

    case Accounts.create_custom_attribute(organization.id, params) do
      {:ok, _definition} ->
        conn
        |> put_flash(:info, "Custom attribute created successfully.")
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/settings/custom-attributes")

      {:error, %Ecto.Changeset{} = changeset} ->
        conn
        |> put_flash(:error, "Could not create custom attribute. Please check the errors below.")
        |> render(:new,
          user: conn.assigns.current_user,
          organization: organization,
          changeset: changeset,
          params: params,
          page_title: "New Custom Attribute"
        )
    end
  end

  def edit(conn, %{"id" => id}) do
    user = conn.assigns.current_user
    organization = conn.assigns.current_organization

    definition = Accounts.get_custom_attribute!(id, organization.id)

    render(conn, :edit,
      user: user,
      organization: organization,
      definition: definition,
      changeset: Authify.Accounts.CustomAttribute.changeset(definition, %{}),
      params: definition_to_params(definition),
      page_title: "Edit Custom Attribute"
    )
  end

  # Converts a definition to the flat params map used to pre-fill the form.
  defp definition_to_params(definition) do
    %{
      "name" => definition.name,
      "type" => definition.type,
      "description" => definition.description,
      "required" => definition.required,
      "self_service" => definition.self_service,
      "expose_in_claims" => definition.expose_in_claims
    }
  end

  def update(conn, %{"id" => id, "custom_attribute" => params}) do
    organization = conn.assigns.current_organization

    definition = Accounts.get_custom_attribute!(id, organization.id)

    case Accounts.update_custom_attribute(definition, params) do
      {:ok, _definition} ->
        conn
        |> put_flash(:info, "Custom attribute updated successfully.")
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/settings/custom-attributes")

      {:error, %Ecto.Changeset{} = changeset} ->
        conn
        |> put_flash(:error, "Could not update custom attribute. Please check the errors below.")
        |> render(:edit,
          user: conn.assigns.current_user,
          organization: organization,
          definition: definition,
          changeset: changeset,
          params: params,
          page_title: "Edit Custom Attribute"
        )
    end
  end

  def delete(conn, %{"id" => id}) do
    organization = conn.assigns.current_organization

    definition = Accounts.get_custom_attribute!(id, organization.id)

    case Accounts.delete_custom_attribute(definition) do
      {:ok, _} ->
        conn
        |> put_flash(:info, "Custom attribute deleted successfully.")
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/settings/custom-attributes")

      {:error, _} ->
        conn
        |> put_flash(:error, "Could not delete custom attribute.")
        |> redirect(to: ~p"/#{conn.assigns.current_organization.slug}/settings/custom-attributes")
    end
  end
end
