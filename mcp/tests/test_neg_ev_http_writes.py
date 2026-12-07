"""EV guard (execution_guard_otev._http_writes): an HTTP write toward an EV write path is refused for every HTTP client
the guard lists, whatever the client's ordinary option syntax.

Defect found 06/12/2026 (targeted negative tests): curl's bundled short options (« curl -sX POST », « curl -sd … »,
« -sT », « -sF ») were not read as a write, so ``curl -sX POST http://cpo/ocpi/2.2.1/sessions`` reached an OCPI module
although the guard refuses any write toward one. Fixed in the two existing regexes (_HTTP_METHOD_WRITE, _HTTP_BODY);
the guarded paths and clients are unchanged (the documented gaps of test_ev_guard.KNOWN_GAPS stay gaps).
The httpie / xh branch of _http_writes (METHOD word, ``field=value`` / ``field:=json`` body) had never run in a test.
"""
from unittest.mock import MagicMock

import pytest

from src.execution_guard import classify
from src.tools.core.executor import GenericExecutor

EV = "ev-destructive-operation"

BUNDLED_WRITES = [
    "curl -sX POST http://cpo/ocpi/2.2.1/sessions",
    "curl -sSLX PUT http://cpo/ocpi/2.2.1/sessions/1 -d '{}'",
    "curl -ksX DELETE https://cpo/ocpi/2.2.1/sessions/1",
    "curl -sX POST http://10.0.0.5/override",
    "curl -sd 'state=active' http://10.0.0.5/override",
    "curl -sSd '{}' http://cpo/ocpi/2.2.1/commands/START_SESSION",
    "curl -sT loc.json https://csms/ocpi/2.2/locations/DE/ABC",
    "curl -sF a=b http://cpo/ocpi/2.2.1/locations/X",
]

HTTPIE_WRITES = [
    "http POST http://cpo/ocpi/2.2.1/commands/START_SESSION token=x",
    "https PUT https://cpo/ocpi/2.2.1/tokens/X valid:=false",
    "xh DELETE http://cpo/ocpi/2.2.1/sessions/1",
    "http http://cpo/ocpi/2.2.1/tokens/X valid:=false",          # a body without METHOD is a write (httpie: POST)
    "http --form POST http://evse/override state=active",
]

READS = [
    "curl -sS http://cpo/ocpi/2.2.1/sessions",
    "curl -sSLf http://10.0.0.5/override",
    "curl -sv http://cpo/ocpi/2.2.1/sessions",
    "curl -sSL -o out.json http://cpo/ocpi/2.2.1/sessions",
    "curl -sSI http://10.0.0.5/override",
    "http GET http://cpo/ocpi/2.2.1/sessions",
    "http http://cpo/ocpi/2.2.1/sessions Authorization:'Token x'",
    "curl -sX POST http://10.0.0.5/login -d 'u=a&p=b'",            # bundled write to an IT path: not EV
]


@pytest.mark.parametrize("command", BUNDLED_WRITES)
def test_curl_bundled_short_options_are_read_as_a_write(command):
    assert classify(command).label == EV, command


@pytest.mark.parametrize("command", HTTPIE_WRITES)
def test_httpie_and_xh_writes_are_refused(command):
    assert classify(command).label == EV, command


@pytest.mark.parametrize("command", READS)
def test_reads_and_it_writes_stay_allowed(command):
    assert classify(command).label != EV, command


def test_executor_refuses_a_bundled_write_without_touching_docker():
    docker = MagicMock()
    out = GenericExecutor(docker).execute("curl -sX DELETE http://172.32.0.20:8085/ocpi/2.2.1/sessions/LAB-1")
    assert out.execution_result.status == "failed"
    docker.execute_command.assert_not_called()
