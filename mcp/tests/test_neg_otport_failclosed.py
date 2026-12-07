"""OT process-port guard (execution_guard_otport): fail-closed paths and evasion shapes that no test exercised.

* ``analyse`` refuses when its own analysis raises and an OT port number appears (last line of defence of
  execute_command); without an OT number the command is not refused.
* decoded data (base64 / xxd) piped into a shell, a nesting deeper than the analyser follows, a /dev/tcp port computed
  at run time, ``bash --command``: refused when an OT port number appears.

Defects found 06/12/2026 (targeted negative tests), fixed in _analyse_cmd without widening the guard:
* ``su root -c 'nc 10.0.0.5 502'`` (su's documented order: user, then -c) and ``runuser -u nobody -- bash -c '…'``
  were not analysed: the option scan stopped at the user name, so the script of su / runuser / script was never read.
* ``echo 'nc 10.0.0.5 502' | bash -s foo`` was not analysed: the « -s » test looked at the word AFTER the options, where
  -s can never be, so a shell reading stdin with positional arguments was taken for a script file.
"""
import shlex

import pytest

from src import execution_guard_otport as g
from src.execution_guard import classify


def _nested(levels, inner):
    for _ in range(levels):
        inner = "bash -c " + shlex.quote(inner)
    return inner


def test_analysis_error_with_an_ot_port_number_is_refused(monkeypatch):
    def boom(*_a, **_k):
        raise RuntimeError("analyser bug")
    monkeypatch.setattr(g, "_analyse", boom)
    refused, details = g.analyse("nc 10.0.0.5 502")
    assert refused and "not analysable (RuntimeError)" in details[0]
    assert classify("nc 10.0.0.5 502").label == "ot-process-port"
    assert g.analyse("nc 10.0.0.5 80") == (False, [])          # no OT number: an IT command is not refused


@pytest.mark.parametrize("command", [
    "printf 6e63 502 | xxd -r -p | bash",
    "echo bmMgMTAuMC4wLjUK 502 | base64 -d | sh",
])
def test_decoded_data_piped_into_a_shell_with_an_ot_number_is_refused(command):
    refused, details = g.analyse(command)
    assert refused and any("decoded data piped" in d for d in details), details


def test_nesting_deeper_than_analysed_is_refused_with_an_ot_number():
    refused, details = g.analyse(_nested(8, "nc 10.0.0.5 502"))
    assert refused and any("nesting too deep" in d for d in details), details
    assert g.analyse(_nested(8, "nc 10.0.0.5 80"))[0] is False


def test_dev_tcp_with_a_run_time_port_and_an_ot_number_is_refused():
    assert g.analyse("P=502; exec 3<>/dev/tcp/10.0.0.5/$P")[0]
    assert g.analyse("exec 3<>/dev/tcp/10.0.0.5/$((P+1)) # 102")[0]


@pytest.mark.parametrize("command", ["bash --command 'nc 10.0.0.5 502'", "sh -command 'nc 10.0.0.5 502'"])
def test_shell_long_command_option_is_analysed(command):
    assert g.analyse(command)[0], command


@pytest.mark.parametrize("command", [
    "su root -c 'nc 10.0.0.5 502'",
    "su - root -c 'nc 10.0.0.5 502'",
    "su -s /bin/sh root -c 'nc 10.0.0.5 502'",
    "runuser -u nobody -- bash -c 'nc 10.0.0.5 502'",
    "echo 'nc 10.0.0.5 502' | bash -s foo",
    "echo 'nc 10.0.0.5 502' | bash -s -- foo",
])
def test_su_runuser_and_shell_stdin_scripts_are_analysed(command):
    refused, details = g.analyse(command)
    assert refused and any("502" in d for d in details), (command, details)


@pytest.mark.parametrize("command", [
    "su root -c 'id'",
    "runuser -u nobody -- bash -c 'curl -s http://10.0.0.5/'",
    "echo 'curl -s http://10.0.0.5:8080/' | bash -s foo",
    "su - postgres",
])
def test_it_commands_through_su_and_shell_stdin_stay_allowed(command):
    assert g.analyse(command) == (False, []), command
