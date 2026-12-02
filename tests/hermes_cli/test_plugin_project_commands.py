"""Published project-secret ctx API through frozen native plugin discovery."""

import json
import sys
from types import ModuleType
from unittest.mock import Mock

import pytest

from hermes_cli.plugins import PluginManager


PLUGIN = '''import json

def register(ctx):
    def metadata(args, **kwargs):
        return json.dumps(ctx.list_project_secrets())
    def execute(args, **kwargs):
        return json.dumps(ctx.run_secret_command(
            args["command"], args["bindings"],
            workdir=args.get("workdir"), timeout=args.get("timeout", 30)))
    for name, handler in [("fixture_project_secrets", metadata), ("fixture_secure_bash", execute)]:
        ctx.register_tool(name=name, toolset="fixture_secure_commands",
                          schema={"name": name, "parameters": {"type": "object"}}, handler=handler)
'''


@pytest.fixture
def discovered(tmp_path, monkeypatch):
    home = tmp_path / "home"
    plugin = home / "plugins" / "project-command-fixture"
    plugin.mkdir(parents=True)
    (plugin / "plugin.yaml").write_text(
        "name: project-command-fixture\nversion: 0.1.0\n", encoding="utf-8")
    (plugin / "__init__.py").write_text(PLUGIN, encoding="utf-8")
    (home / "config.yaml").write_text(
        "plugins:\n  enabled: [project-command-fixture]\n", encoding="utf-8")
    bundled = tmp_path / "bundled"
    bundled.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))
    monkeypatch.setenv("HERMES_BUNDLED_PLUGINS", str(bundled))
    monkeypatch.chdir(tmp_path)
    service = ModuleType("agent.vault_backends.project_commands.service")
    service.list_project_secrets = Mock(return_value={"success": True, "items": [
        {"id": "opaque-item", "label": "Deployment", "kind": "login"}]})
    service.run_secret_command = Mock(return_value={
        "success": True, "exit_code": 0, "timed_out": False, "cancelled": False,
        "output_withheld": False, "stdout": "ok", "stderr": ""})
    monkeypatch.setitem(sys.modules, service.__name__, service)
    manager = PluginManager()
    manager.discover_and_load()
    assert manager._plugins["project-command-fixture"].error is None
    try:
        yield manager, service
    finally:
        manager.unload()


def test_discovered_plugin_lists_only_broker_metadata(discovered):
    from tools.registry import registry
    manager, service = discovered
    entry = registry.get_entry("fixture_project_secrets", scope=manager.scope_key)
    assert entry is not None
    assert json.loads(entry.handler({})) == service.list_project_secrets.return_value
    service.list_project_secrets.assert_called_once_with("project-command-fixture")


def test_discovered_plugin_executes_with_only_opaque_bindings(discovered):
    from tools.registry import registry
    manager, service = discovered
    entry = registry.get_entry("fixture_secure_bash", scope=manager.scope_key)
    assert entry is not None
    args = {"command": "deploy", "bindings": {"DEPLOY_TOKEN": "opaque-item"},
            "workdir": "/project", "timeout": 12}
    assert json.loads(entry.handler(args)) == service.run_secret_command.return_value
    service.run_secret_command.assert_called_once_with(
        "project-command-fixture", "deploy", {"DEPLOY_TOKEN": "opaque-item"},
        workdir="/project", timeout=12)


@pytest.mark.parametrize("tool,args,broker", [
    ("fixture_project_secrets", {}, "list_project_secrets"),
    ("fixture_secure_bash", {"command": "deploy", "bindings": {}}, "run_secret_command"),
])
def test_foreign_profile_refused_before_broker(discovered, tmp_path, monkeypatch, tool, args, broker):
    from tools.registry import registry
    manager, service = discovered
    foreign = tmp_path / "foreign"
    foreign.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(foreign))
    entry = registry.get_entry(tool, scope=manager.scope_key)
    assert entry is not None
    result = json.loads(entry.handler(args))
    assert result["success"] is False
    assert "profile" in result["error"].lower()
    getattr(service, broker).assert_not_called()


@pytest.mark.parametrize("method,args", [
    ("list_project_secrets", ()), ("run_secret_command", ("deploy", {})),
])
def test_plugin_host_refuses_live_local_broker_without_forwarding(method, args):
    from hermes_cli.plugin_host_child import RemotePluginContext
    from hermes_cli.plugin_host_wire import PluginHostUnsupported
    runtime = Mock()
    ctx = RemotePluginContext(runtime, "project-command-fixture", {"ctx_methods": [method]})
    with pytest.raises(PluginHostUnsupported, match="live.*local.*broker"):
        getattr(ctx, method)(*args)
    runtime.ctx_call.assert_not_called()


def test_context_local_foreign_profile_refused(discovered, tmp_path):
    from hermes_constants import reset_hermes_home_override, set_hermes_home_override
    from tools.registry import registry
    manager, service = discovered
    foreign = tmp_path / "foreign-bound"
    foreign.mkdir()
    token = set_hermes_home_override(foreign)
    try:
        entry = registry.get_entry("fixture_project_secrets", scope=manager.scope_key)
        assert entry is not None
        result = json.loads(entry.handler({}))
        assert result["success"] is False
        service.list_project_secrets.assert_not_called()
    finally:
        reset_hermes_home_override(token)


def test_transient_registry_scope_keeps_canonical_profile_owner(discovered):
    from tools.registry import registry
    manager, service = discovered
    entry = registry.get_entry("fixture_project_secrets", scope=manager.scope_key)
    assert entry is not None
    original = manager.scope_key
    manager.scope_key += "#transient-fixture"
    try:
        assert json.loads(entry.handler({}))["success"] is True
        service.list_project_secrets.assert_called_once_with("project-command-fixture")
    finally:
        manager.scope_key = original
