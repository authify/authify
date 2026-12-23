defmodule Authify.Accounts.User do
  @moduledoc """
  User schema with single organization relationship.
  Each user belongs to exactly one organization with a specific role.
  """

  use Ecto.Schema
  import Ecto.Changeset
  import Ecto.Query

  alias Authify.Accounts.{
    Group,
    GroupMembership,
    Organization,
    UserCustomAttribute,
    UserEmail
  }

  @derive {Jason.Encoder,
           except: [
             :organization,
             :group_memberships,
             :groups,
             :user_custom_attributes,
             :emails,
             :hashed_password,
             :session_version,
             :password_reset_token,
             :password_reset_expires_at,
             :password,
             :password_confirmation,
             :totp_secret,
             :totp_backup_codes,
             :scim_created_at,
             :scim_updated_at,
             :__meta__
           ]}

  @type t :: %__MODULE__{
          id: integer(),
          hashed_password: String.t(),
          first_name: String.t() | nil,
          last_name: String.t() | nil,
          username: String.t() | nil,
          organization_id: integer() | nil,
          role: String.t(),
          active: boolean(),
          password_reset_required: boolean(),
          session_version: non_neg_integer(),
          organization: Organization.t(),
          emails: [UserEmail.t()],
          inserted_at: DateTime.t(),
          updated_at: DateTime.t()
        }

  schema "users" do
    field :hashed_password, :string
    field :first_name, :string
    field :last_name, :string
    field :username, :string
    field :role, :string, default: "user"
    field :active, :boolean, default: true
    field :password_reset_required, :boolean, default: false
    field :session_version, :integer, default: 0
    field :password_reset_token, :string
    field :plaintext_reset_token, :string, virtual: true
    field :password_reset_expires_at, :utc_datetime
    field :theme_preference, :string, default: "auto"
    field :password, :string, virtual: true
    field :password_confirmation, :string, virtual: true

    # TOTP MFA fields
    field :totp_secret, :string
    field :totp_enabled_at, :utc_datetime
    field :totp_backup_codes, :string
    field :totp_backup_codes_generated_at, :utc_datetime

    # Extended profile fields
    field :avatar_url, :string
    field :locale, :string
    field :zoneinfo, :string
    field :phone_number, :string
    field :phone_number_verified, :boolean, default: false
    field :website, :string
    field :team, :string
    field :title, :string

    # SCIM provisioning fields
    field :external_id, :string
    field :scim_created_at, :utc_datetime
    field :scim_updated_at, :utc_datetime

    belongs_to :organization, Organization

    has_many :emails, UserEmail, on_delete: :delete_all
    has_many :group_memberships, GroupMembership, on_delete: :delete_all
    has_many :user_custom_attributes, UserCustomAttribute, on_delete: :delete_all
    many_to_many :groups, Group, join_through: GroupMembership

    timestamps(type: :utc_datetime)
  end

  # Fields the generic changeset may cast. These are profile data any
  # authorized update path may change.
  @profile_fields [
    :first_name,
    :last_name,
    :username,
    :theme_preference,
    :external_id,
    :avatar_url,
    :locale,
    :zoneinfo,
    :phone_number,
    :phone_number_verified,
    :website,
    :team,
    :title
  ]

  # Privileged fields that must never be mass-assigned through the generic
  # changeset: organization placement, role, account status, and the forced
  # password-reset flag all change access or tenant boundaries. Account
  # status is set only by the explicit enable/disable paths; organization
  # placement and role only by the trusted creation fields below and
  # `role_changeset/2`.

  # Privileged fields trusted creation paths may set. Only code that has
  # already decided the new user's organization and role (invitations,
  # organization setup, admin user creation) may pass them. Account status
  # (`active`) is deliberately not a creation attribute: SCIM provisioning
  # applies it explicitly after creation.
  @creation_fields [:organization_id, :role]

  @password_fields [:password, :password_confirmation]

  @doc """
  Generic changeset for profile data.

  Privileged fields (`organization_id`, `role`, `active`,
  `password_reset_required`) are deliberately not cast here, so request
  parameters can never move a user between organizations or escalate their
  role or status through a generic update. `organization_id` is therefore
  immutable on update. Use `create_changeset/3` for creation and
  `role_changeset/2` for role changes.
  """
  def changeset(user, attrs) do
    changeset(user, attrs, Authify.PasswordPolicy.default_policy())
  end

  def changeset(user, attrs, policy) do
    user
    |> cast(attrs, @profile_fields ++ @password_fields)
    |> validate_username()
    |> validate_role()
    |> validate_password(policy)
    |> validate_theme_preference()
    |> validate_external_id()
    |> validate_url_field(:avatar_url)
    |> validate_url_field(:website)
    |> normalize_phone_number()
    |> validate_phone_number()
    |> maybe_reset_phone_verified()
    |> foreign_key_constraint(:organization_id, name: "users_organization_id_fkey")
  end

  @doc """
  Changeset for trusted user creation paths.

  Builds on `registration_changeset/3` and additionally casts the privileged
  creation fields (organization and role). Callers must have already
  established which organization and role the new user receives; never pass
  raw request parameters to this changeset. Account status is not a creation
  attribute — use `Authify.Accounts.disable_user/1` after creation.
  """
  def create_changeset(user, attrs) do
    create_changeset(user, attrs, Authify.PasswordPolicy.default_policy())
  end

  def create_changeset(user, attrs, policy) do
    user
    |> registration_changeset(attrs, policy)
    |> cast(attrs, @creation_fields)
    |> validate_role()
  end

  @doc """
  Changeset for explicitly changing a user's role.

  This is the only changeset that casts `:role`. Callers must have already
  established that the actor is allowed to change roles (for example an
  organization admin managing their own organization).
  """
  def role_changeset(user, attrs) do
    user
    |> cast(attrs, [:role])
    |> validate_role()
  end

  @doc """
  Changeset for user registration with email.

  Requires at least one email address with primary=true.
  """
  def registration_changeset(user, attrs) do
    registration_changeset(user, attrs, Authify.PasswordPolicy.default_policy())
  end

  def registration_changeset(user, attrs, policy) do
    user
    |> changeset(attrs, policy)
    |> cast_assoc(:emails, required: true, with: &UserEmail.nested_changeset/2)
    |> validate_has_primary_email()
    |> validate_required([:password])
    |> put_password_hash()
  end

  @doc """
  Changeset for updating user emails.

  Ensures user always has exactly one primary email.
  """
  def email_changeset(user, attrs) do
    user
    |> cast(attrs, [])
    |> cast_assoc(:emails, with: &UserEmail.nested_changeset/2)
    |> validate_has_primary_email()
    |> validate_has_at_least_one_email()
  end

  @doc false
  def password_changeset(user, attrs) do
    password_changeset(user, attrs, Authify.PasswordPolicy.default_policy())
  end

  def password_changeset(user, attrs, policy) do
    user
    |> cast(attrs, @password_fields)
    |> validate_password(policy)
    |> put_password_hash()
    |> maybe_clear_password_reset_required()
  end

  @doc """
  Returns the primary email for a user.

  Raises if user has no primary email (should never happen with proper validation).
  Automatically preloads emails if not already loaded.
  """
  def get_primary_email(%__MODULE__{emails: emails}) when is_list(emails) do
    case Enum.find(emails, & &1.primary) do
      nil -> raise "User has no primary email"
      email -> email
    end
  end

  def get_primary_email(%__MODULE__{} = user) do
    # Emails not loaded, we need to query directly
    import Ecto.Query

    case Authify.Repo.one(
           from e in UserEmail,
             where: e.user_id == ^user.id and e.primary == true
         ) do
      nil -> raise "User has no primary email"
      email -> email
    end
  end

  @doc """
  Returns the primary email value (string) for a user.
  """
  def get_primary_email_value(user) do
    get_primary_email(user).value
  end

  @doc """
  Checks if a user's primary email is verified.
  """
  def primary_email_verified?(%__MODULE__{} = user) do
    primary = get_primary_email(user)
    not is_nil(primary.verified_at)
  end

  # Validates that user has at least one email marked as primary
  defp validate_has_primary_email(changeset) do
    case get_change(changeset, :emails) do
      nil ->
        # No changes to emails, check existing
        case changeset.data do
          %{emails: %Ecto.Association.NotLoaded{}} ->
            # Emails not loaded, can't validate
            changeset

          %{emails: emails} when is_list(emails) ->
            if Enum.any?(emails, & &1.primary) do
              changeset
            else
              add_error(changeset, :emails, "must have exactly one primary email")
            end

          _ ->
            changeset
        end

      emails ->
        # Changes to emails, validate changesets
        primary_count =
          Enum.count(emails, fn email_changeset ->
            case email_changeset do
              %Ecto.Changeset{} -> get_field(email_changeset, :primary) == true
              %UserEmail{} -> email_changeset.primary == true
              _ -> false
            end
          end)

        cond do
          primary_count == 0 ->
            add_error(changeset, :emails, "must have exactly one primary email")

          primary_count > 1 ->
            add_error(changeset, :emails, "can only have one primary email")

          true ->
            changeset
        end
    end
  end

  # Validates that user has at least one email
  defp validate_has_at_least_one_email(changeset) do
    case get_change(changeset, :emails) do
      nil ->
        changeset

      emails ->
        # Filter out emails marked for deletion
        active_emails =
          Enum.reject(emails, fn email_changeset ->
            case email_changeset do
              %Ecto.Changeset{} -> get_change(email_changeset, :action) == :delete
              _ -> false
            end
          end)

        if Enum.empty?(active_emails) do
          add_error(changeset, :emails, "must have at least one email address")
        else
          changeset
        end
    end
  end

  defp validate_username(changeset) do
    changeset
    |> validate_required([:username])
    |> validate_length(:username, min: 3, max: 50)
    |> validate_format(:username, ~r/^[a-zA-Z0-9][a-zA-Z0-9._-]*[a-zA-Z0-9]$/,
      message:
        "must start and end with alphanumeric characters and can contain letters, numbers, dots, hyphens, and underscores"
    )
    |> unique_constraint([:username, :organization_id],
      message: "username already exists in this organization"
    )
  end

  defp validate_role(changeset) do
    validate_inclusion(changeset, :role, ["admin", "user"])
  end

  defp validate_theme_preference(changeset) do
    validate_inclusion(changeset, :theme_preference, ["auto", "light", "dark"])
  end

  defp validate_external_id(changeset) do
    changeset
    |> validate_length(:external_id, max: 255)
    |> validate_format(:external_id, ~r/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/,
      message:
        "must start with alphanumeric character and can contain letters, numbers, dots, hyphens, and underscores"
    )
    |> validate_external_id_immutability()
    |> unique_constraint([:external_id, :organization_id],
      message: "external_id already exists in this organization"
    )
  end

  # Ensure external_id cannot be changed once set
  defp validate_external_id_immutability(changeset) do
    case {get_field(changeset, :id), get_change(changeset, :external_id)} do
      {id, new_external_id} when not is_nil(id) and not is_nil(new_external_id) ->
        # This is an update (user has an id)
        old_external_id = changeset.data.external_id

        if old_external_id && old_external_id != new_external_id do
          add_error(changeset, :external_id, "cannot be changed once set")
        else
          changeset
        end

      _ ->
        # This is a new user or external_id is not being changed
        changeset
    end
  end

  defp validate_password(%Ecto.Changeset{valid?: false} = changeset, _policy), do: changeset

  defp validate_password(changeset, policy) do
    changeset
    |> Authify.PasswordPolicy.validate_password(policy)
    |> validate_confirmation(:password, message: "does not match password")
  end

  defp validate_url_field(changeset, field) do
    case get_change(changeset, field) do
      nil ->
        changeset

      "" ->
        changeset

      _ ->
        validate_format(changeset, field, ~r/\Ahttps?:\/\/.+\z/,
          message: "must be a valid URL starting with http:// or https://"
        )
    end
  end

  defp normalize_phone_number(changeset) do
    case get_change(changeset, :phone_number) do
      nil ->
        changeset

      "" ->
        changeset

      value ->
        normalized = String.replace(value, ~r/[\s\-\.\(\)]/, "")
        put_change(changeset, :phone_number, normalized)
    end
  end

  defp validate_phone_number(changeset) do
    case get_change(changeset, :phone_number) do
      nil ->
        changeset

      "" ->
        changeset

      _ ->
        validate_format(changeset, :phone_number, ~r/\A\+[1-9]\d{6,14}\z/,
          message: "must be in E.164 format (e.g. +12125551234)"
        )
    end
  end

  defp maybe_reset_phone_verified(changeset) do
    if get_change(changeset, :phone_number) &&
         not Map.has_key?(changeset.changes, :phone_number_verified) do
      put_change(changeset, :phone_number_verified, false)
    else
      changeset
    end
  end

  defp put_password_hash(
         %Ecto.Changeset{valid?: true, changes: %{password: password}} = changeset
       ) do
    put_change(changeset, :hashed_password, Bcrypt.hash_pwd_salt(password))
  end

  defp put_password_hash(changeset), do: changeset

  # A successful password change satisfies any outstanding "must change
  # password" requirement and revokes tokens issued before the change (so any
  # other active sessions are signed out).
  defp maybe_clear_password_reset_required(%Ecto.Changeset{changes: %{password: _}} = changeset) do
    changeset
    |> put_change(:password_reset_required, false)
    |> put_change(:session_version, (changeset.data.session_version || 0) + 1)
  end

  defp maybe_clear_password_reset_required(changeset), do: changeset

  @doc """
  Returns the avatar URL for a user.

  Returns the custom avatar_url if set, otherwise falls back to a Gravatar URL
  derived from the user's primary email address. Works with both preloaded and
  unloaded email associations (performs a DB query when emails are not preloaded).
  """
  def avatar_url(%__MODULE__{avatar_url: url}) when is_binary(url) and url != "", do: url

  def avatar_url(%__MODULE__{} = user) do
    email =
      case primary_email_from_loaded(user) do
        nil -> get_primary_email_value_safe(user)
        email -> email
      end

    case email do
      nil ->
        nil

      email ->
        hash =
          :crypto.hash(:md5, String.downcase(String.trim(email)))
          |> Base.encode16(case: :lower)

        "https://www.gravatar.com/avatar/#{hash}?s=200&d=identicon"
    end
  end

  defp primary_email_from_loaded(%__MODULE__{emails: emails}) when is_list(emails) do
    case Enum.find(emails, & &1.primary) do
      nil -> nil
      email -> email.value
    end
  end

  defp primary_email_from_loaded(_), do: nil

  defp get_primary_email_value_safe(user) do
    get_primary_email_value(user)
  rescue
    _ -> nil
  end

  def apply_scim_timestamps(changeset, attrs \\ %{}) do
    changeset
    |> allow_scim_field(:scim_created_at, Map.get(attrs, :scim_created_at))
    |> allow_scim_field(:scim_updated_at, Map.get(attrs, :scim_updated_at))
  end

  defp allow_scim_field(changeset, _field, nil), do: changeset

  defp allow_scim_field(changeset, field, value) do
    Ecto.Changeset.put_change(changeset, field, value)
  end

  @doc """
  Verifies the password.
  """
  def valid_password?(%__MODULE__{hashed_password: hashed_password}, password)
      when is_binary(hashed_password) and byte_size(password) > 0 do
    Bcrypt.verify_pass(password, hashed_password)
  end

  def valid_password?(_, _) do
    Bcrypt.no_user_verify()
    false
  end

  @doc """
  Returns true when the user must change their password before continuing.

  Set by admins via `Authify.Accounts.force_password_reset/1` and cleared when
  the user successfully changes their password.
  """
  def password_reset_required?(%__MODULE__{password_reset_required: value}), do: value == true

  @doc """
  Returns the user's full name.
  """
  def full_name(%__MODULE__{first_name: first_name, last_name: last_name}) do
    [first_name, last_name]
    |> Enum.filter(&(&1 && String.trim(&1) != ""))
    |> Enum.join(" ")
    |> case do
      "" -> nil
      name -> name
    end
  end

  @doc """
  Checks if user is an admin in a specific organization.
  """
  def admin?(%__MODULE__{} = user, organization_id) when is_integer(organization_id) do
    user.organization_id == organization_id and user.role == "admin" and user.active
  end

  @doc """
  Checks if user is a global admin (member of the global organization with admin role).
  """
  def global_admin?(%__MODULE__{
        organization: %{slug: "authify-global"},
        role: "admin",
        active: true
      }),
      do: true

  def global_admin?(%__MODULE__{organization: organization} = user)
      when not is_nil(organization) do
    organization.slug == "authify-global" and user.role == "admin" and user.active
  end

  def global_admin?(_), do: false

  @doc """
  Legacy function - checks if user is a super admin (global Authify admin).
  For backwards compatibility, delegates to global_admin?.
  """
  def super_admin?(%__MODULE__{} = user) do
    global_admin?(user)
  end

  def super_admin?(_), do: false

  @doc """
  Gets the user's role in a specific organization.
  """
  def role_in_organization(%__MODULE__{} = user, organization_id)
      when is_integer(organization_id) do
    if user.organization_id == organization_id and user.active do
      user.role
    else
      nil
    end
  end

  @doc """
  Checks if user is an active member of a specific organization.
  """
  def active_member_of?(%__MODULE__{} = user, organization_id) when is_integer(organization_id) do
    member_of?(user, organization_id) and user.active
  end

  @doc """
  Checks if user is an active member of a specific organization.
  """
  def member_of?(%__MODULE__{} = user, organization_id) when is_integer(organization_id) do
    user.organization_id == organization_id
  end

  @default_username_seed "user"

  @doc """
  Ensures user creation attributes contain a username.

  When `attrs` already carries a non-blank `username` (string or atom key), the
  supplied value is preserved and normal changeset validation applies (format,
  length, per-organization uniqueness — duplicates and invalid values are
  rejected rather than silently rewritten). When `username` is absent or blank,
  a sanitized, per-organization-unique username is generated with
  `generate_unique_username/3`, seeded from the primary email's local part when
  the attributes include emails.

  Uses the given repo for uniqueness checks so it can run inside transactions
  and data migrations.
  """
  def ensure_username(attrs, organization_id, repo) when is_map(attrs) do
    supplied = Map.get(attrs, "username") || Map.get(attrs, :username)

    if is_binary(supplied) and String.trim(supplied) != "" do
      attrs
    else
      generated = generate_unique_username(username_seed(attrs), organization_id, repo)
      put_username(attrs, generated)
    end
  end

  # Keep the map's key style: Ecto casting rejects maps mixing atom and string
  # keys, so an all-atom map (e.g. SCIM provisioning attributes) gets the
  # generated username under an atom key.
  defp put_username(attrs, username) do
    cond do
      Map.has_key?(attrs, :username) ->
        Map.put(attrs, :username, username)

      Enum.any?(Map.keys(attrs), &is_atom/1) ->
        Map.put(attrs, :username, username)

      true ->
        Map.put(attrs, "username", username)
    end
  end

  @doc """
  Derives a sanitized username seed from an email address (its local part).

  Returns `@default_username_seed` when the local part is unusable, such as
  when it sanitizes to an empty string or is shorter than the minimum username
  length, so callers can rely on the result being a usable seed.
  """
  def username_seed_from_email(email) when is_binary(email) do
    local_part = email |> String.split("@") |> List.first()
    seed = clean_username(local_part)

    if String.length(seed) >= 3, do: seed, else: @default_username_seed
  end

  def username_seed_from_email(_email), do: @default_username_seed

  defp username_seed(attrs) do
    emails = Map.get(attrs, "emails") || Map.get(attrs, :emails) || []

    emails
    |> Enum.find(&primary_email_entry?/1)
    |> email_entry_value()
    |> username_seed_from_email()
  end

  defp primary_email_entry?(%{"primary" => primary}), do: primary == true
  defp primary_email_entry?(%{primary: primary}), do: primary == true
  defp primary_email_entry?(_entry), do: false

  defp email_entry_value(%{"value" => value}) when is_binary(value), do: value
  defp email_entry_value(%{value: value}) when is_binary(value), do: value
  defp email_entry_value(_entry), do: nil

  @doc """
  Generates a unique username based on preferred username within an organization.

  Seeds that are not binaries, or that sanitize to an empty string (e.g. "!!!"),
  fall back to `@default_username_seed` so the result is always a usable
  username.
  """
  def generate_unique_username(preferred_username, organization_id, repo) do
    base_username = clean_username(preferred_username)

    # A seed that sanitizes to nothing would otherwise produce a blank username;
    # fall back to the default seed.
    base_username = if base_username == "", do: @default_username_seed, else: base_username

    if username_available?(base_username, organization_id, repo) do
      base_username
    else
      find_available_username(base_username, organization_id, repo, 1)
    end
  end

  defp clean_username(preferred_username) when is_binary(preferred_username) do
    preferred_username
    |> String.downcase()
    |> String.replace(~r/[^a-z0-9._-]/, "")
    # Leading/trailing separators are invalid in usernames (the format requires
    # alphanumeric boundaries), so trim them from generated values.
    |> String.trim("._-")
    # Limit length for suffix space
    |> String.slice(0, 30)
    |> String.trim("._-")
  end

  defp clean_username(_preferred_username), do: ""

  defp username_available?(username, organization_id, repo) do
    query =
      if organization_id do
        from(u in __MODULE__,
          where: u.username == ^username and u.organization_id == ^organization_id
        )
      else
        from(u in __MODULE__,
          where: u.username == ^username and is_nil(u.organization_id)
        )
      end

    # exists?/2 guards against multiple matching rows (possible among legacy
    # organization-less users) where one/1 would raise.
    not repo.exists?(query)
  end

  defp find_available_username(base_username, organization_id, repo, attempt)
       when attempt < 1000 do
    candidate = "#{base_username}#{:rand.uniform(9999)}"

    if username_available?(candidate, organization_id, repo) do
      candidate
    else
      find_available_username(base_username, organization_id, repo, attempt + 1)
    end
  end

  defp find_available_username(base_username, _organization_id, _repo, _attempt) do
    # Fallback after 1000 attempts
    "#{base_username}#{DateTime.utc_now() |> DateTime.to_unix()}"
  end

  @doc """
  Generates a secure password reset token.
  """
  def generate_password_reset_token do
    :crypto.strong_rand_bytes(32) |> Base.url_encode64(padding: false)
  end

  @doc """
  Returns a changeset for password reset token generation.
  """
  def password_reset_changeset(%__MODULE__{} = user) do
    plaintext_token = generate_password_reset_token()
    token_hash = hash_password_reset_token(plaintext_token)

    # 24 hours
    expires_at =
      DateTime.utc_now() |> DateTime.add(24 * 60 * 60, :second) |> DateTime.truncate(:second)

    user
    |> Ecto.Changeset.change(%{
      password_reset_token: token_hash,
      plaintext_reset_token: plaintext_token,
      password_reset_expires_at: expires_at
    })
  end

  @doc """
  Returns a changeset for password reset completion.
  """
  def password_reset_completion_changeset(%__MODULE__{} = user, attrs) do
    password_reset_completion_changeset(user, attrs, Authify.PasswordPolicy.default_policy())
  end

  def password_reset_completion_changeset(%__MODULE__{} = user, attrs, policy) do
    user
    |> password_changeset(attrs, policy)
    |> Ecto.Changeset.put_change(:password_reset_token, nil)
    |> Ecto.Changeset.put_change(:password_reset_expires_at, nil)
  end

  @doc """
  Checks if a password reset token is valid and not expired.
  """
  def valid_password_reset_token?(%__MODULE__{} = user) do
    user.password_reset_token != nil and
      user.password_reset_expires_at != nil and
      DateTime.compare(DateTime.utc_now(), user.password_reset_expires_at) == :lt
  end

  def role_permits?(user, required_role, organization_id) do
    global_admin?(user) ||
      (user.active &&
         role_in_organization(user, organization_id) |> check_role_hierarchy(required_role))
  end

  defp check_role_hierarchy(user_role, required_role) do
    role_hierarchy = %{
      "user" => 1,
      "admin" => 2,
      "super_admin" => 3
    }

    user_level = Map.get(role_hierarchy, user_role, 0)
    required_level = Map.get(role_hierarchy, required_role, 999)

    user_level >= required_level
  end

  @doc """
  Hashes a password reset token for secure storage.
  Uses SHA-256 for fast hashing (tokens are already random and long).
  """
  def hash_password_reset_token(token) when is_binary(token) do
    :crypto.hash(:sha256, token)
    |> Base.encode64()
  end

  @doc """
  Verifies a plaintext reset token against a stored hash.
  Returns true if the token matches, false otherwise.
  """
  def verify_password_reset_token(plaintext_token, token_hash)
      when is_binary(plaintext_token) and is_binary(token_hash) do
    computed_hash = hash_password_reset_token(plaintext_token)
    Plug.Crypto.secure_compare(computed_hash, token_hash)
  end

  def verify_password_reset_token(_, _), do: false

  # TOTP MFA Helper Functions

  @doc """
  Checks if TOTP is enabled for the user.
  """
  def totp_enabled?(%__MODULE__{totp_enabled_at: nil}), do: false
  def totp_enabled?(%__MODULE__{}), do: true

  @doc """
  Checks if TOTP is required for the user based on organization settings.
  Returns true if the organization requires MFA but the user hasn't enabled it.
  """
  def totp_required?(%__MODULE__{} = user, organization) do
    org_requires_mfa = Authify.Configurations.get_organization_setting(organization, :require_mfa)
    org_requires_mfa && !totp_enabled?(user)
  end

  # WebAuthn MFA Helper Functions

  @doc """
  Checks if WebAuthn is enabled for the user by checking for registered credentials.
  """
  def webauthn_enabled?(%__MODULE__{} = user) do
    # Check if user has any WebAuthn credentials
    Authify.Repo.exists?(
      from c in Authify.MFA.WebAuthnCredential,
        where: c.user_id == ^user.id
    )
  end

  @doc """
  Checks if WebAuthn is required for the user based on organization settings.
  Returns true if the organization requires WebAuthn but the user hasn't enabled it.
  """
  def webauthn_required?(%__MODULE__{} = user, organization) do
    org_requires_webauthn =
      Authify.Configurations.get_organization_setting(organization, :require_webauthn) || false

    org_requires_webauthn && !webauthn_enabled?(user)
  end

  @doc """
  Checks if any MFA method (TOTP or WebAuthn) is enabled for the user.
  """
  def mfa_enabled?(%__MODULE__{} = user) do
    totp_enabled?(user) || webauthn_enabled?(user)
  end

  @doc """
  Checks if MFA is required for the user based on organization settings.
  Returns true if the organization requires MFA but the user hasn't enabled any method.
  """
  def mfa_required?(%__MODULE__{} = user, organization) do
    org_requires_mfa =
      Authify.Configurations.get_organization_setting(organization, :require_mfa) || false

    org_requires_mfa && !mfa_enabled?(user)
  end
end
