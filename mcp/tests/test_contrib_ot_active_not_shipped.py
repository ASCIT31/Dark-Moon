"""R2-02 — no image ships active OT code outside the typed tool darkmoon_ot_probe.

contrib/ot-active was removed on 2026-12-06 (owner decision): the protocol wrappers live only in
ot/lib/darkmoon_ot_probe and run only through ot-probe. This static guard makes sure a future edit cannot ship or
re-activate a standalone path: no Dockerfile copies contrib/ (nor the whole build context, nor the whole ot/ tree, nor
a standalone wrapper), no compose file mounts contrib/, no MCP/API module imports ot_safety or contrib, the toolbox
allow-list names no OT wrapper, and no agent prompt invokes one.
"""
from __future__ import annotations

import glob
import os
import re

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
WRAPPERS = ("modbus", "s7", "enip", "bacnet", "knx", "opcua", "http", "tcp", "ocpp", "ocpi")
WRAPPER_NAMES = tuple(f"ot-{w}" for w in WRAPPERS)
SKIP_DIRS = {".git", "node_modules", "contrib", ".angular", "dist"}


def _walk(root, pred):
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fn in files:
            if pred(fn):
                yield os.path.join(dirpath, fn)


def _read(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def _dockerfiles():
    return sorted(_walk(REPO, lambda fn: fn.startswith("Dockerfile") or fn.endswith(".Dockerfile")))


def _copy_sources(text):
    """Source operands of every COPY/ADD instruction (line continuations joined, flags and the destination dropped;
    multi-stage ``--from=`` copies read from another stage, not from the build context, and are skipped)."""
    joined = re.sub(r"\\\r?\n", " ", text)
    out = []
    for line in joined.splitlines():
        m = re.match(r"^\s*(COPY|ADD)\s+(.*)$", line, re.I)
        if not m:
            continue
        args = m.group(2).strip()
        if args.startswith("["):  # JSON form
            ops = re.findall(r'"([^"]*)"', args)
        else:
            ops = args.split()
        if any(o.startswith("--from") for o in ops):
            continue
        ops = [o for o in ops if not o.startswith("--")]
        out.extend(ops[:-1])
    return out


def test_dockerfiles_never_copy_contrib_nor_an_ot_wrapper():
    files = _dockerfiles()
    assert any(os.path.basename(f) == "Dockerfile" and os.path.dirname(f) == REPO for f in files)
    for path in files:
        rel = os.path.relpath(path, REPO)
        root_context = os.path.dirname(path) == REPO  # built with the repository root as context
        for src in _copy_sources(_read(path)):
            s = src.lstrip("./") if src not in (".", "./") else src
            assert not s.startswith("contrib"), f"{rel} copies {src!r}: contrib/ must never enter an image"
            assert "ot_safety" not in s, f"{rel} copies {src!r}: the OT gateway must never enter an image"
            assert not any(s.rstrip("/").endswith(w) for w in WRAPPER_NAMES), f"{rel} copies an OT wrapper: {src!r}"
            if root_context:
                assert src not in (".", "./", "*", "/"), f"{rel} copies the whole repository context ({src!r})"
                assert s.rstrip("/") not in ("ot", "ot/bin"), f"{rel} copies the whole ot/ tree ({src!r})"


def test_active_code_does_not_live_outside_contrib():
    assert not os.path.exists(os.path.join(REPO, "mcp", "src", "ot_safety")), "ot_safety must stay in contrib/"
    for w in WRAPPER_NAMES:
        assert not os.path.exists(os.path.join(REPO, "ot", "bin", w)), f"ot/bin/{w} would ship with the Toolbox"


def test_compose_files_do_not_mount_contrib():
    for path in sorted(glob.glob(os.path.join(REPO, "docker-compose*.yml"))):
        assert not re.search(r"(^|[\s\"'./])contrib/", _read(path), re.M), f"{os.path.basename(path)} mounts contrib/"


_IMPORT = re.compile(r"^\s*(?:from|import)\s+(?:src\.|mcp\.src\.)?(ot_safety|contrib)\b", re.M)
_PATH_HACK = re.compile(r"""["'][^"'\n]*\bcontrib[/\\][^"'\n]*["']|\bot_safety\b""")


@pytest.mark.parametrize("sub", ["src", "api"])
def test_no_mcp_module_imports_ot_safety_or_contrib(sub):
    root = os.path.join(REPO, "mcp", sub)
    assert os.path.isdir(root)
    for path in _walk(root, lambda fn: fn.endswith(".py")):
        txt = _read(path)
        rel = os.path.relpath(path, REPO)
        assert not _IMPORT.search(txt), f"{rel} imports the archived OT code"
        assert not _PATH_HACK.search(txt), f"{rel} references ot_safety / a contrib/ path"


def test_server_registers_no_ot_tool():
    """The archived gateway's tools stay unregistered. Community (owner decision, toolbox-common separation): the MCP
    server exposes NO OT typed tool at all — neither the archived gateway (no ot_scope, no shell tool list, no import
    of the archive) NOR the darkmoon_ot_probe / darkmoon_ot_assess typed tools, which are Pro-only. The Toolbox image
    (ot/bin, ot/lib) is unchanged and common to both editions; only the MCP exposure is removed here."""
    txt = _read(os.path.join(REPO, "mcp", "src", "server.py"))
    for name in ("ot_scope", "ot_safety", "OT_SHELL_TOOLS"):
        assert name not in txt, f"server.py references {name}"
    # Community MCP does not import the probe workflow nor define any OT/ADO typed tool.
    assert "from src.tools.workflows.ot_probe import _OtProbeWorkflow" not in txt
    assert re.findall(r"^def ot_probe\(", txt, re.M) == []
    assert re.findall(r"^def ot_assess\(", txt, re.M) == []
    assert re.findall(r"^def ado_audit\(", txt, re.M) == []


def test_allowlist_names_no_ot_wrapper():
    txt = _read(os.path.join(REPO, "mcp", "src", "tools", "core", "allowlist.py"))
    for name in WRAPPER_NAMES + ("ot_probe", "ot-probe"):
        assert not re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", txt), f"allowlist.py names {name}"


# An invocation: the install path of a wrapper, the archived gateway's ot_scope tool, or the wrapper name followed by
# its JSON argument. W13: darkmoon_ot_probe is the shipped typed tool (permission per agent), no longer an invocation
# of the archive.
_INVOKE = re.compile(r"ot/bin/ot-(?:" + "|".join(WRAPPERS) + r")(?![\w-])"
                     r"|\b(?:darkmoon_)?ot_scope\b"
                     r"|(?<![\w/-])ot-(?:" + "|".join(WRAPPERS) + r")(?![\w-])\s+['\"]?\{")


def test_no_agent_invokes_an_ot_wrapper():
    agents = sorted(glob.glob(os.path.join(REPO, "conf", "agents", "*.md")))
    assert agents
    for path in agents:
        m = _INVOKE.search(_read(path))
        assert not m, f"{os.path.basename(path)} invokes an archived OT wrapper: {m.group(0)!r}"


def test_guard_patterns_catch_what_they_are_meant_to_catch():
    """Self-test of the patterns above on synthetic snippets (no file is touched)."""
    assert _copy_sources("COPY contrib/ot-active/bin/ /opt/x/\n") == ["contrib/ot-active/bin/"]
    assert _copy_sources("COPY --chown=0:0 a \\\n  b /dst/\n") == ["a", "b"]
    assert _copy_sources("COPY --from=builder /out /out\n") == []
    assert _copy_sources('COPY ["ot/bin/ot-s7", "/opt/"]\n') == ["ot/bin/ot-s7"]
    assert _IMPORT.search("from src.ot_safety.gateway import Gateway") and _IMPORT.search("import contrib.x")
    assert _INVOKE.search("run /opt/darkmoon/ot/bin/ot-modbus now") and _INVOKE.search("call ot_scope(...)")
    assert not _INVOKE.search("darkmoon_ot_probe(protocol='modbus', ...)")
    assert _INVOKE.search("ot-s7 '{\"target\": \"10.0.0.1\"}'")
    assert not _INVOKE.search("ot-offline pcap /tmp/x.pcap") and not _INVOKE.search("the ot-ocpp wrapper is archived")
