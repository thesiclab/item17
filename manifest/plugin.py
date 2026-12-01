"""Manifest and generator plugins: the base class a site package's generators entry point builds on.

A plugin adds a class kind or a sandbox feature the core does not ship (for example a full-screen browser on a tty). It is
listed in EXTENSIONS of the site package's generators entry point (common/registry.py) and is asked, in list order:

  manifest_keys     top-level manifest tables it owns (the schema refuses them otherwise)
  sandbox_keys      [sandbox] keys it owns
  parse(ctx)        its parse of the manifest, kept as Manifest.ext[name] (None: nothing for this class). ctx holds
                    data, cls, uid, command, helpers, sandbox, private_network, where and parts (which capabilities
                    the manifest asks for). Refuse with manifest.schema.ManifestError.
  class_kind        True when a class it parses is a kind of its own (no queue trigger, like a [service] class)
  own_unit          True when service() writes the whole unit of a class it parses with its own short hardening list
                    and no mount namespace (an always-on display): the core's NoExecPaths, LimitCORE and entry-point
                    rules do not apply to it, and the read sweep models it with the host's view (manifest.schema.own_unit)
  home_dir(m)       the class's HOME, or None for the default
  groups(m)         more supplementary groups of the class's units
  sysusers_lines(m) more lines for the class's sysusers file (before the membership lines)
  tmpfiles_home(m)  the tmpfiles line of the class's HOME, or None for the default
  service(m, helper)  the whole unit text, or None to let the core write it. A whole unit must hide host IPC as the
                    core's do: TemporaryFileSystem=/run:ro and the binds of manifest.generate.run_binds(m)
  service_env(m)    more Environment= lines of a core-written unit
  bind_read_only(m) more BindReadOnlyPaths= entries of a core-written unit
  files(m)          more installed files: path -> content
  shell_helper(m)   the helper whose unit lines `jobctl shell` uses, or None for the main unit
  shell_command(m, cmd, shell)  the command line `jobctl shell` runs, or None for the default

Every hook is optional; the defaults below change nothing. Generated output must stay deterministic.
"""

from __future__ import annotations


class Plugin:
    name = ""
    manifest_keys: tuple[str, ...] = ()
    sandbox_keys: tuple[str, ...] = ()
    class_kind = False
    own_unit = False

    def parse(self, ctx: dict):
        return None

    def home_dir(self, m):
        return None

    def groups(self, m) -> list[str]:
        return []

    def sysusers_lines(self, m) -> list[str]:
        return []

    def tmpfiles_home(self, m):
        return None

    def service(self, m, helper=None):
        return None

    def service_env(self, m) -> list[str]:
        return []

    def bind_read_only(self, m) -> list[str]:
        return []

    def files(self, m) -> dict[str, str]:
        return {}

    def shell_helper(self, m):
        return None

    def shell_command(self, m, cmd: list[str], shell: str):
        return None
