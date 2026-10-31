"""Conformance gate for the shipped plugin fleet.

Every plugin is imported and exercised against a sandbox session. This exists
because the registry loads plugins best-effort: a module that raises on import
is *skipped with a warning*, so a broken plugin looks like a working install
until an operator needs it mid-engagement.

Three classes of defect are caught here, all of which were real:

  * import failure on an older interpreter (an f-string with a backslash in its
    expression is rejected before Python 3.12)
  * a variable that is only assigned inside one branch and read in another
    (``UnboundLocalError``)
  * a missing import that only fires on a non-default code path (``NameError``)

The suite is deliberately sandboxed: ``SandboxSession.exec`` returns "" and
records the command, so nothing touches a network or a real host.
"""
import importlib.util
import pathlib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[1]
PLUGIN_DIR = REPO / "plugins"

REQUIRED_ATTRS = ("name", "description", "category")

#: Plugins with deliberate side effects that must not run in a test process.
#: ``local-file-sharer`` binds a real TCP port and serves files from it, so it
#: is checked for import + contract only.
SIDE_EFFECT_PLUGINS = {"local_file_sharer.py"}

#: Flag shapes an operator actually types. A plugin that only survives `run([])`
#: is broken on first use, so the common forms are all exercised.
ARG_SETS = [
    [],
    ["--target=10.0.0.5"],
    ["--deep"],
    ["--full"],
    ["--mode=aggressive"],
    ["--lhost=10.0.0.1", "--lport=4444"],
    ["--subnet=10.0.0.0/24", "--ports=22,80,445"],
]


class SandboxSession:
    """Stand-in for a ManagedAgent / v2 Session that executes nothing."""

    host = ip = "10.0.0.5"
    id = "sandbox-agent"
    os = os_type = platform = "linux"
    username = "sandbox"
    integrity = "medium"

    def __init__(self):
        self.commands = []

    def exec(self, cmd, timeout=15, value=True, **kwargs):
        self.commands.append(cmd)
        return ""

    run = execute = send_command = exec

    def close(self):
        return None


class SandboxDB:
    """Accepts writes and records them."""

    def __init__(self):
        self.loot_rows = []
        self.finding_rows = []

    def add_loot(self, **kwargs):
        self.loot_rows.append(kwargs)
        return "loot"

    def add_finding(self, data=None, **kwargs):
        self.finding_rows.append(data or kwargs)
        return "finding"

    def upsert_host(self, data=None, **kwargs):
        return None

    def add_service(self, *args, **kwargs):
        return "svc"

    def search_loot(self, **kwargs):
        return list(self.loot_rows)


def _plugin_files():
    return sorted(p for p in PLUGIN_DIR.glob("*.py")
                  if not p.name.startswith("__"))


def _load(path):
    spec = importlib.util.spec_from_file_location(
        f"conformance_{path.stem}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _plugin_class(module):
    from core.plugin import NexPlugin
    for name in dir(module):
        obj = getattr(module, name)
        if (isinstance(obj, type) and issubclass(obj, NexPlugin)
                and obj is not NexPlugin):
            return obj
    return None


class PluginFleetConformanceTests(unittest.TestCase):
    def test_every_plugin_imports(self):
        """A module that raises here is silently skipped by the registry."""
        failures = []
        for path in _plugin_files():
            try:
                _load(path)
            except Exception as exc:                     # noqa: BLE001
                failures.append(f"{path.name}: {type(exc).__name__}: {exc}")
        self.assertEqual(failures, [],
                         "plugins must import on the target interpreter")

    def test_every_plugin_honours_the_contract(self):
        problems = []
        for path in _plugin_files():
            module = _load(path)
            cls = _plugin_class(module)
            if cls is None:
                problems.append(f"{path.name}: no NexPlugin subclass")
                continue
            missing = [a for a in REQUIRED_ATTRS
                       if not str(getattr(cls, a, "") or "").strip()]
            if missing:
                problems.append(f"{path.name}: missing {', '.join(missing)}")
            if not callable(getattr(cls, "run", None)):
                problems.append(f"{path.name}: run() is not callable")
        self.assertEqual(problems, [])

    def test_every_plugin_runs_without_raising(self):
        """Covers the reports/teardown paths, not just the happy path."""
        problems = []
        for path in _plugin_files():
            module = _load(path)
            cls = _plugin_class(module)
            if cls is None:
                problems.append(f"{path.name}: no NexPlugin subclass")
                continue

            for args in ARG_SETS:
                instance = cls()
                instance._session = SandboxSession()
                instance._db = SandboxDB()
                if path.name in SIDE_EFFECT_PLUGINS:
                    break            # import + contract already proven
                try:
                    instance.run(instance._session, list(args))
                except Exception as exc:                 # noqa: BLE001
                    problems.append(
                        f"{path.name} {args or '[]'}: "
                        f"{type(exc).__name__}: {exc}")
                    break
        self.assertEqual(problems, [],
                         "no plugin may raise when run in a sandbox")

    def test_run_returns_text_or_none(self):
        """The API stringifies run(): a non-str return renders as garbage."""
        problems = []
        for path in _plugin_files():
            if path.name in SIDE_EFFECT_PLUGINS:
                continue
            module = _load(path)
            cls = _plugin_class(module)
            instance = cls()
            instance._session = SandboxSession()
            instance._db = SandboxDB()
            result = instance.run(instance._session, [])
            if result is not None and not isinstance(result, str):
                problems.append(f"{path.name}: returned {type(result).__name__}")
        self.assertEqual(problems, [])


if __name__ == "__main__":
    unittest.main()
