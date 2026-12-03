defmodule AuthifyWeb.OAuthHTML do
  use AuthifyWeb, :html

  embed_templates "oauth_html/*"

  def scope_description("openid", _custom_scopes), do: "Verify your identity"

  def scope_description("profile", _custom_scopes),
    do: "Access your basic profile information (name)"

  def scope_description("email", _custom_scopes), do: "Access your email address"
  def scope_description("phone", _custom_scopes), do: "Access your phone number"
  def scope_description("groups", _custom_scopes), do: "Access your group memberships"

  def scope_description(scope, custom_scopes) when is_map(custom_scopes) do
    case Map.get(custom_scopes, scope) do
      description when is_binary(description) and description != "" ->
        "Access #{description}"

      _ ->
        "Access #{scope} information"
    end
  end
end
