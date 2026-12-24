"""A valid-until-revoked certificate is "unknown" until its revocation_uri answers."""
import copy
import io
import json
import urllib.error
import uuid

import pytest

from progenly import REVOCATION_STATES, Progenly, VerifyResult, verify_envelope
from progenly import client as client_mod


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


@pytest.fixture
def server(monkeypatch):
    calls, queue = [], []

    def fake_urlopen(req, timeout=None):
        calls.append(req)
        body = queue.pop(0)
        if isinstance(body, BaseException):
            raise body
        return _Resp(json.dumps(body).encode("utf-8"))

    monkeypatch.setattr(client_mod.urllib.request, "urlopen", fake_urlopen)
    return calls, queue


def revocable(cert):
    """The fixture's birth id, asserting it is a revocation_checked certificate."""
    v = cert["validity"]
    assert v["validity_model"] == "revocation_checked", v["validity_model"]
    return v["revocation_uri"].split("/births/")[1].split("/")[0]


def test_offline_alone_is_unknown_not_valid(cert_revocable):
    revocable(cert_revocable)
    r = verify_envelope(cert_revocable)
    assert r.ok is True and r.revocation == "unknown" and r.status == "unknown"
    assert "revocation: not checked, so the status is unknown, not valid" in r.notes


def test_a_not_revoked_answer_makes_it_valid(cert_revocable):
    birth = revocable(cert_revocable)
    r = verify_envelope(cert_revocable, revocation_answer={"birth_id": birth, "revoked": False})
    assert (r.ok, r.revocation, r.status) == (True, "not_revoked", "valid")


def test_a_revoked_answer_makes_it_invalid(cert_revocable):
    birth = revocable(cert_revocable)
    r = verify_envelope(cert_revocable, revocation_answer={"birth_id": birth, "revoked": True})
    assert (r.ok, r.revocation, r.status) == (False, "revoked", "invalid")
    assert "revoked: the owner revoked this birth certificate" in r.reasons
    assert not r


def test_an_answer_for_another_birth_is_unknown(cert_revocable):
    birth = revocable(cert_revocable)
    other = str(uuid.uuid4())
    assert other != birth
    r = verify_envelope(cert_revocable, revocation_answer={"birth_id": other, "revoked": False})
    assert r.status == "unknown"


@pytest.mark.parametrize("answer", [{}, {"revoked": "no"}, {"revoked": None}])
def test_an_answer_without_a_boolean_is_unknown(cert_revocable, answer):
    revocable(cert_revocable)
    assert verify_envelope(cert_revocable, revocation_answer=answer).status == "unknown"


def test_a_bad_signature_is_invalid_whatever_the_answer(cert_revocable):
    birth = revocable(cert_revocable)
    bad = copy.deepcopy(cert_revocable)
    bad["subject"]["display_name"] += "x"
    r = verify_envelope(bad, revocation_answer={"birth_id": birth, "revoked": False})
    assert r.status == "invalid" and r.revocation == "not_revoked"


def test_time_bounded_needs_no_revocation_check():
    r = VerifyResult(True, True)
    assert (r.revocation, r.status) == ("not_applicable", "valid")
    assert set(REVOCATION_STATES) == {"not_revoked", "revoked", "unknown", "not_applicable"}


def test_client_check_revocation_asks_progenly(server, cert_revocable):
    calls, queue = server
    birth = revocable(cert_revocable)
    queue.append({"birth_id": birth, "revoked": False, "revocation_list": "x"})
    r = Progenly().verify(envelope=cert_revocable, check_revocation=True)
    assert r.status == "valid"
    assert calls[0].get_full_url() == f"https://progenly.com/api/v1/births/{birth}/revocation"


def test_client_check_revocation_unreachable_is_unknown(server, cert_revocable):
    calls, queue = server
    revocable(cert_revocable)
    queue.append(urllib.error.URLError("down"))
    r = Progenly().verify(envelope=cert_revocable, check_revocation=True)
    assert r.status == "unknown" and r.ok is True
    assert any("couldn't be reached" in n and "unknown, not valid" in n for n in r.notes)


def test_client_check_revocation_timeout_is_unknown(server, cert_revocable):
    calls, queue = server
    revocable(cert_revocable)
    queue.append(TimeoutError("read timed out"))
    assert Progenly().verify(envelope=cert_revocable, check_revocation=True).status == "unknown"


def test_client_does_not_ask_another_host(server, cert_revocable):
    calls, queue = server
    revocable(cert_revocable)
    r = Progenly(base_url="https://staging.example").verify(envelope=cert_revocable, check_revocation=True)
    assert calls == [] and r.status == "unknown"
    assert any("is not on https://staging.example" in n for n in r.notes)


def test_client_without_check_makes_no_request(server, cert_revocable):
    calls, queue = server
    assert Progenly().verify(envelope=cert_revocable).status == "unknown" and calls == []


def test_server_verdict_carries_revocation(server, cert_revocable):
    calls, queue = server
    queue.append({"ok": True, "issuer_bound": True, "reasons": [], "notes": [], "revocation": "not_revoked", "status": "valid"})
    assert Progenly().verify(envelope=cert_revocable, offline=False).status == "valid"
    queue.append({"ok": True, "issuer_bound": True, "reasons": [], "notes": []})  # an older server
    assert Progenly().verify(envelope=cert_revocable, offline=False).status == "unknown"


def test_check_revocation_on_a_time_bounded_certificate_asks_nothing(server, cert_fixture):
    calls, queue = server
    assert cert_fixture["validity"]["validity_model"] == "time_bounded"
    r = Progenly().verify(envelope=cert_fixture, check_revocation=True)
    assert calls == [] and r.revocation == "not_applicable"


@pytest.mark.parametrize("tail", ["/revocation", "x/y/revocation", "x?y/revocation"])
def test_a_revocation_uri_that_is_not_a_birth_status_is_not_asked(server, cert_revocable, tail):
    calls, queue = server
    cert = copy.deepcopy(cert_revocable)
    cert["validity"]["revocation_uri"] = "https://progenly.com/api/v1/births/" + tail
    answer, why = Progenly()._revocation_answer(cert)
    assert answer is None and calls == [] and "isn't a birth's revocation status" in why
