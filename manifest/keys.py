"""Core field names shared by manifest parsing and site policy validation."""

TOP_KEYS = frozenset({"schema", "class", "uid", "description", "command", "helpers", "enabled", "schedule", "token",
                      "sandbox", "io", "routes", "adapters", "quota", "credentials", "environment", "stop_post",
                      "service", "after_run", "agent", "monitor"})
SANDBOX_KEYS = frozenset({"private_network", "ip_address_allow", "bind_read_only", "bind_read_write",
                          "runtime_max_sec", "read_everything", "idle_priority", "forward", "hardening_opt_out",
                          "code_roots", "private_code"})
