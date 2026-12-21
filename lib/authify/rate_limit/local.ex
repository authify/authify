defmodule Authify.RateLimit.Local do
  @moduledoc false

  use Hammer, backend: :ets, algorithm: :fix_window
end
