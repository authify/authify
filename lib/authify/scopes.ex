defmodule Authify.Scopes do
  @moduledoc """
  Centralized scope definitions and validation for the application.

  Scopes control access to various parts of the API and are used by:
  - Personal Access Tokens
  - OAuth Applications (Management API apps)
  - Authorization codes and access tokens

  ## Org-defined custom scopes

  Beyond the built-in scopes listed here, an organization can define custom
  scopes (see `Authify.Accounts.CustomScope`). Custom scopes are:

  - Org-scoped: each organization defines its own set, visible to all of its
    OAuth applications
  - Requestable end to end by OAuth clients: application registration, request
    validation, the consent screen, and OIDC discovery all accept them
  - OAuth-only: they do not apply to Personal Access Tokens or Management API
    applications, which keep the built-in scope sets
  - Claim-gating: custom attributes emit OIDC claims when the client holds the
    attribute's configured `claim_scope`, so a custom scope is what lets a
    custom attribute surface

  The custom-attribute emission path already supports arbitrary scope names;
  the gates that matter are application registration and request validation,
  which both validate against the organization's registered scopes.
  """

  @oauth_scopes [
    "openid",
    "profile",
    "email",
    "phone",
    "groups"
  ]

  @management_api_scopes [
    # Management API OAuth apps
    "management_app:read",
    "management_app:write",
    # User management
    "users:read",
    "users:write",
    # Group management
    "groups:read",
    "groups:write",
    # Invitation management
    "invitations:read",
    "invitations:write",
    # OAuth application management
    "applications:read",
    "applications:write",
    # Application group management
    "application_groups:read",
    "application_groups:write",
    # SAML service provider management
    "saml:read",
    "saml:write",
    # Certificate management
    "certificates:read",
    "certificates:write",
    # SCIM client management (outbound provisioning)
    "scim_clients:read",
    "scim_clients:write",
    # Organization configuration
    "organizations:read",
    "organizations:write",
    # Audit log access
    "audit_logs:read",
    # Task management
    "tasks:read",
    "tasks:write"
  ]

  # Profile scopes are only for Personal Access Tokens
  @pat_only_scopes [
    "profile:read",
    "profile:write"
  ]

  # SCIM 2.0 provisioning scopes
  @scim_scopes [
    # Broad SCIM scopes
    "scim:read",
    "scim:write",
    # Resource-specific scopes
    "scim:users:read",
    "scim:users:write",
    "scim:groups:read",
    "scim:groups:write",
    # Self-service scopes
    "scim:me",
    "scim:me:write"
  ]

  @doc """
  Returns all valid OAuth scopes (openid, profile, email, phone, groups).
  """
  def oauth_scopes, do: @oauth_scopes

  @doc """
  Returns all valid Management API scopes.
  """
  def management_api_scopes, do: @management_api_scopes

  @doc """
  Returns PAT-only scopes (profile:read, profile:write).
  """
  def pat_only_scopes, do: @pat_only_scopes

  @doc """
  Returns all SCIM 2.0 scopes.
  """
  def scim_scopes, do: @scim_scopes

  @doc """
  Returns all valid scopes for Personal Access Tokens (Management API + PAT-only + SCIM).
  """
  def pat_scopes, do: @management_api_scopes ++ @pat_only_scopes ++ @scim_scopes

  @doc """
  Returns all valid scopes (OAuth + Management API + PAT-only + SCIM).
  """
  def all_valid_scopes,
    do: @oauth_scopes ++ @management_api_scopes ++ @pat_only_scopes ++ @scim_scopes

  @doc """
  Checks if a scope is a valid OAuth scope.
  """
  def valid_oauth_scope?(scope), do: scope in @oauth_scopes

  @doc """
  Checks if a scope is a valid Management API scope.
  """
  def valid_management_api_scope?(scope), do: scope in @management_api_scopes

  @doc """
  Checks if a scope is valid (either OAuth or Management API).
  """
  def valid_scope?(scope), do: scope in all_valid_scopes()

  @doc """
  Returns a map of scopes grouped by category for UI display.
  """
  def scopes_by_category do
    %{
      "OAuth/OIDC" => [
        {"openid", "OpenID Connect authentication"},
        {"profile", "Read user profile information"},
        {"email", "Read user email address"},
        {"phone", "Read user phone number"},
        {"groups", "Read user group memberships"}
      ],
      "User Management" => [
        {"users:read", "Read user information in organization"},
        {"users:write", "Manage users in organization"}
      ],
      "Invitations" => [
        {"invitations:read", "Read invitations in organization"},
        {"invitations:write", "Manage invitations in organization"}
      ],
      "Applications" => [
        {"applications:read", "Read OAuth applications in organization"},
        {"applications:write", "Manage OAuth applications in organization"}
      ],
      "Groups" => [
        {"groups:read", "Read groups and memberships in organization"},
        {"groups:write", "Manage groups and memberships in organization"}
      ],
      "Application Groups" => [
        {"application_groups:read", "Read application groups in organization"},
        {"application_groups:write", "Manage application groups in organization"}
      ],
      "SAML" => [
        {"saml:read", "Read SAML service providers in organization"},
        {"saml:write", "Manage SAML service providers in organization"}
      ],
      "Certificates" => [
        {"certificates:read", "Read certificates in organization"},
        {"certificates:write", "Manage certificates in organization"}
      ],
      "SCIM Clients" => [
        {"scim_clients:read", "Read SCIM client configurations for outbound provisioning"},
        {"scim_clients:write", "Manage SCIM client configurations for outbound provisioning"}
      ],
      "Organizations" => [
        {"organizations:read", "Read organization configuration and settings"},
        {"organizations:write", "Manage organization configuration and settings"}
      ],
      "Audit Logs" => [
        {"audit_logs:read", "Read audit logs for organization"}
      ],
      "Tasks" => [
        {"tasks:read", "Read task information for organization"},
        {"tasks:write", "Manage tasks in organization (cancel, etc.)"}
      ],
      "Profile" => [
        {"profile:read", "Read your own profile information"},
        {"profile:write", "Update your own profile information"}
      ],
      "Management API" => [
        {"management_app:read", "Read Management API OAuth apps"},
        {"management_app:write", "Manage Management API OAuth apps"}
      ],
      "SCIM 2.0 Provisioning" => [
        {"scim:read", "Read all SCIM resources (users, groups)"},
        {"scim:write", "Manage all SCIM resources (users, groups)"},
        {"scim:users:read", "Read SCIM user resources"},
        {"scim:users:write", "Manage SCIM user resources"},
        {"scim:groups:read", "Read SCIM group resources"},
        {"scim:groups:write", "Manage SCIM group resources"},
        {"scim:me", "Read your own SCIM resource (self-service)"},
        {"scim:me:write", "Update your own SCIM resource (self-service)"}
      ]
    }
  end
end
