# This file is responsible for configuring your application
# and its dependencies with the aid of the Config module.
#
# This configuration file is loaded before any dependency and
# is restricted to this project.

# General application configuration
import Config

config :authify,
  ecto_repos: [Authify.Repo],
  generators: [timestamp_type: :utc_datetime],
  # Production uses eventually consistent cluster counters; local development
  # and tests keep the local-only backend for speed.
  rate_limit_backend: if(config_env() == :prod, do: :distributed, else: :ets)

# Configures the endpoint
config :authify, AuthifyWeb.Endpoint,
  url: [host: "localhost"],
  adapter: Bandit.PhoenixAdapter,
  render_errors: [
    formats: [html: AuthifyWeb.ErrorHTML, json: AuthifyWeb.ErrorJSON],
    layout: false
  ],
  pubsub_server: Authify.PubSub,
  live_view: [signing_salt: "H9twhOz4"]

# Whether the session cookie is marked `Secure` (HTTPS-only). Disabled by
# default for dev/test over plain HTTP; enabled in production (see prod.exs).
config :authify, :session_secure, false

# Reverse proxies that may set X-Forwarded-For. Defaults to RFC1918 private
# ranges plus loopback (for same-host reverse proxies such as nginx) so
# typical internal deployments and Kubernetes ingresses work out of the box;
# forwarding headers from untrusted peers are ignored and the direct peer
# address is used. For hardened deployments, narrow this to exact proxy
# IPs/CIDRs or set it to [] to ignore forwarding headers entirely. Configure
# with a list of IPs/CIDRs here, or via the TRUSTED_PROXIES environment
# variable (comma-separated); when set, the environment variable overrides
# this value.
config :authify,
       :trusted_proxies,
       ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128"]

# Configures the mailer
#
# By default it uses the "Local" adapter which stores the emails
# locally. You can see the emails in your browser, at "/dev/mailbox".
#
# For production it's recommended to configure a different adapter
# at the `config/runtime.exs`.
config :authify, Authify.Mailer, adapter: Swoosh.Adapters.Local

# Configure esbuild (the version is required)
config :esbuild,
  version: "0.25.4",
  authify: [
    args:
      ~w(js/app.js --bundle --target=es2022 --outdir=../priv/static/assets --external:/fonts/* --external:/images/* --loader:.woff=file --loader:.woff2=file --alias:@=.),
    cd: Path.expand("../assets", __DIR__),
    env: %{"NODE_PATH" => [Path.expand("../deps", __DIR__), Mix.Project.build_path()]}
  ]

# Configures Elixir's Logger
config :logger, :default_formatter,
  format: "$time $metadata[$level] $message\n",
  metadata: [:request_id]

# Use Jason for JSON parsing in Phoenix
config :phoenix, :json_library, Jason

# Guardian configuration
#
# The JWT secret_key is intentionally NOT configured here. Compile-time
# secrets are baked into the release, and any fallback value here would be
# public knowledge (the Docker build sets no secrets), letting anyone forge
# tokens. The secret is resolved from GUARDIAN_SECRET_KEY / SECRET_KEY_BASE
# at boot in config/runtime.exs (see Authify.Secrets.guardian_secret_key/1),
# which refuses to start production without one.
config :authify, Authify.Guardian, issuer: "authify"

# Oban job processing configuration
config :authify, Oban,
  engine: Oban.Engines.Dolphin,
  notifier: Oban.Notifiers.PG,
  repo: Authify.Repo,
  queues: [tasks: 10, scheduled: 5],
  plugins: [
    {Oban.Plugins.Cron,
     crontab: [
       # Daily maintenance at 2 AM UTC - cleanup expired invitations
       {"0 2 * * *", Authify.Tasks.Workers.Scheduled.CleanupExpiredInvitations}
     ]}
  ]

# Import environment specific config. This must remain at the bottom
# of this file so it overrides the configuration defined above.
import_config "#{config_env()}.exs"
