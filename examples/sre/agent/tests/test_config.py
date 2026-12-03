import pytest

from sre_agent.__main__ import main
from sre_agent.config import Config, InvalidConfig

URL = {"FORT_TOOL_OPS_URL": "http://host.openshell.internal:7450/tools/ops/mcp"}


def test_defaults_follow_design_14():
    cfg = Config.from_env(URL)
    assert (cfg.model, cfg.effort, cfg.namespaces) == ("claude-opus-5-5", "medium", ("checkout", "payments"))
    assert (cfg.sweep_interval, cfg.approval_poll, cfg.approval_max_wait) == (300, 15, 960)


@pytest.mark.parametrize("env", [
    {},
    {"FORT_TOOL_OPS_URL": "file:///etc/passwd"},
    {**URL, "SRE_SWEEP_INTERVAL_SECONDS": "29"},
    {**URL, "SRE_NAMESPACES": "checkout,Kube_System"},
    {**URL, "SRE_EFFORT": "extreme"},
])
def test_invalid_env_is_rejected(env):
    with pytest.raises(InvalidConfig):
        Config.from_env(env)


def test_invalid_env_exits_2(capsys):
    assert main({}) == 2
    assert main(URL) == 2  # no ANTHROPIC_API_KEY
