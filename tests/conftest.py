import pytest


@pytest.fixture
def cli_in_process(monkeypatch):
    """Let a test patch plugin code or limits. A separate worker would not see the patch."""
    from sovereign_plugins import cli
    from sovereign_plugins.registry import default_registry

    monkeypatch.setattr(cli, "run_isolated", lambda plugin_id, request: default_registry().get(plugin_id).run(request))
