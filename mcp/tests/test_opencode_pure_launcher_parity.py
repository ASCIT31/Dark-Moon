"""OPENCODE_PURE — the launcher privacy gate refuses exactly the values the embedded OpenCode holds true (RC6 annex Q3 a;
independent audit confrontation B2-13). Same file in Pro and Community.

OpenCode v1.19.6 (f4e363c8, the version Dockerfile.opencode builds) reads the variable in two places:
  - packages/opencode/src/effect/runtime-flags.ts:4,18, used by plugin/index.ts:181 to load the SERVER plugins (the
    privacy plugin darkmoon-privacy.ts among them): Effect 4.0.0-beta.83 Config.boolean + withDefault(false): true for
    exactly "true", "yes", "on", "1", "y" (case-sensitive literals, effect/src/Config.ts:939-971); "false", "no",
    "off", "0", "n" or unset: false; any other value fails the configuration (withDefault covers missing data only)
    and the layer dies (Layer.orDie), so no session can call the model;
  - packages/core/src/flag/flag.ts:3-6,66 (TUI plugins): truthy() = "true" or "1", in any case.
rc5 refused "1" / "true" in any case only: OPENCODE_PURE=yes|on|y removed every server plugin while the gate let the
launch through (launch prompt untokenised). The gate now refuses the union of the two readings and nothing else."""
import pytest

from test_privacy_plugin_managed_config import launcher, refused  # noqa: F401  (shared fake docker fixture)

HELD_TRUE = ["1", "true", "yes", "on", "y", "TRUE", "True", "tRuE"]
NOT_HELD_TRUE = ["", "0", "false", "no", "off", "n", "YES", "On", "Y", "2", "enabled", "pure", "truee", "yess"]


@pytest.mark.parametrize("value", HELD_TRUE)
def test_gate_refuses_every_value_opencode_holds_true(launcher, value):
    r = launcher("a prompt", env=f"OPENCODE_PURE={value}")
    assert refused(r) and "OPENCODE_PURE" in r.stderr, (value, r.stdout, r.stderr)


@pytest.mark.parametrize("value", NOT_HELD_TRUE)
def test_gate_serves_values_opencode_does_not_hold_true(launcher, value):
    r = launcher("a prompt", env=f"OPENCODE_PURE={value}")
    assert r.returncode == 0 and "LAUNCHED" in r.stdout, (value, r.stdout, r.stderr)


@pytest.mark.parametrize("value", ["yes", "on", "y"])
def test_documented_off_modes_still_win(launcher, value):
    """Privacy switched off on purpose in the container is served whatever OPENCODE_PURE says (unchanged)."""
    r = launcher("a prompt", env=f"DARKMOON_PROMPT_TOKENIZE=0\nOPENCODE_PURE={value}")
    assert r.returncode == 0 and "LAUNCHED" in r.stdout, (value, r.stdout, r.stderr)
