import Config

# Set the runtime environment (used instead of Mix.env() which isn't available in releases)
config :authify, env: :test

# Configure your database
#
# The MIX_TEST_PARTITION environment variable can be used
# to provide built-in test partitioning in CI environment.
# Run `mix help test` for more information.
# Use READ COMMITTED isolation for test connections to reduce MySQL InnoDB gap
# locking during ordinary reads/scans. Note that duplicate-key checks on unique
# indexes still take gap/next-key locks, so async sandbox tests must not insert
# the same unique-key values concurrently (see Authify.TestUnique).
after_connect_fn =
  {MyXQL, :query!, ["SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED", []]}

# The sandbox pool must be larger than ExUnit's max_cases (defaults to
# schedulers_online * 2) so that tests doing async preloading (which spawn a
# Task that needs its own connection) don't exhaust the pool and drop requests.
# Without this headroom, CI runners with few cores (pool == max_cases) hit
# "could not checkout the connection" flakes.
pool_size = System.schedulers_online() * 2 + 10

# Preloader tasks spawned by async tests can briefly outnumber the pool. Give
# queued checkouts enough time to wait instead of dropping requests at the
# tight default ownership-proxy queue timeout (queue_target * 2).
queue_target = 1_000
queue_interval = 5_000

if System.get_env("CI_MODE") do
  config :authify, Authify.Repo,
    username: "authifytest",
    password: "authifytest",
    hostname: "127.0.0.1",
    database: "authify_test#{System.get_env("MIX_TEST_PARTITION")}",
    pool: Ecto.Adapters.SQL.Sandbox,
    pool_size: pool_size,
    queue_target: queue_target,
    queue_interval: queue_interval,
    after_connect: after_connect_fn
else
  config :authify, Authify.Repo,
    username: "root",
    password: "",
    hostname: "localhost",
    database: "authify_test#{System.get_env("MIX_TEST_PARTITION")}",
    pool: Ecto.Adapters.SQL.Sandbox,
    pool_size: pool_size,
    queue_target: queue_target,
    queue_interval: queue_interval,
    after_connect: after_connect_fn
end

# We don't run a server during test. If one is required,
# you can enable the server option below.
config :authify, AuthifyWeb.Endpoint,
  http: [ip: {127, 0, 0, 1}, port: 4002],
  secret_key_base: "t2I8RWPriihUV+lAkspYyw9DBXXMXI0EBln95SrqepUXGlrrswafwLL2mw28xFPO",
  server: false

# In test we don't send emails
config :authify, Authify.Mailer, adapter: Swoosh.Adapters.Test

# Disable swoosh api client as it is only required for production adapters
config :swoosh, :api_client, false

# Print only warnings and errors during test
config :logger, level: :warning

# Initialize plugs at runtime for faster test compilation
config :phoenix, :plug_init_mode, :runtime

# Enable helpful, but potentially expensive runtime checks
config :phoenix_live_view,
  enable_expensive_runtime_checks: true

# Disable rate limiting by default in tests
# Individual tests can enable it using the RateLimitTest helper module
config :authify, :rate_limiting_enabled, false

# Widen rate limit windows in tests so count-based assertions are deterministic.
# Hammer's fixed window is aligned to absolute time; with the default 60s window a
# burst of 61 requests can straddle a boundary and reset the counter mid-test.
# The org-configurable *limit* is unchanged (60 for oauth); only the window grows.
config :authify, :rate_limit_scale_ms, %{oauth: 3_600_000}

# Disable metrics in test environment
config :authify, :metrics_enabled, false

# Run SCIM provisioning synchronously in tests to avoid race conditions and sleeps
config :authify, :sync_provisioning_in_tests, true

# Use Oban testing mode to prevent jobs from running automatically
config :authify, Oban, testing: :inline
