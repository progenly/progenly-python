import json
import pathlib

import pytest

FIXTURE = pathlib.Path(__file__).parent / "fixtures" / "cert.json"


@pytest.fixture
def cert_fixture():
    return json.loads(FIXTURE.read_text())


@pytest.fixture
def cert_revocable():
    """A real public certificate (Meridian's, as issued) that is valid until revoked."""
    return json.loads((FIXTURE.parent / "cert_revocable.json").read_text())


@pytest.fixture(autouse=True)
def _fresh_colony_sessions():
    """Colony sessions are cached per process; start every test without one."""
    from progenly import client

    client._SESSIONS.clear()
    yield
    client._SESSIONS.clear()
