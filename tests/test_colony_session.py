"""Colony sign-in: one session per (Colony, key) per process, 2FA, and a 429 that says wait."""
from __future__ import annotations

import base64
import email.message
import io
import json
import time
import urllib.error
import urllib.parse

import pytest

from progenly import ColonySignInError, Progenly
from progenly import client as client_mod


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


@pytest.fixture
def colony(monkeypatch):
    calls, queue = [], []

    def fake_urlopen(req, timeout=None):
        calls.append(req)
        body = queue.pop(0)
        if isinstance(body, Exception):
            raise body
        return _Resp(json.dumps(body).encode("utf-8"))

    monkeypatch.setattr(client_mod.urllib.request, "urlopen", fake_urlopen)
    return calls, queue


def jwt(exp_in: float) -> str:
    payload = base64.urlsafe_b64encode(json.dumps({"exp": time.time() + exp_in}).encode()).rstrip(b"=").decode()
    return f"h.{payload}.s"


def http_error(code: int, body: dict | None = None, retry_after: str | None = None) -> urllib.error.HTTPError:
    headers = email.message.Message()
    if retry_after is not None:
        headers["Retry-After"] = retry_after
    fp = io.BytesIO(json.dumps(body).encode()) if body is not None else None
    return urllib.error.HTTPError("https://thecolony.ai/x", code, "err", headers, fp)


def paths(calls):
    return [urllib.parse.urlparse(c.get_full_url()).path for c in calls]


def my_merges(p, key="col_k"):
    return p.my_merges(colony_api_key=key, colony_client_id="aud")


def test_one_sign_in_serves_many_calls(colony):
    calls, queue = colony
    session = jwt(3600)
    queue += [{"access_token": session}, {"id_token": "i1"}, {"as_parent": []},
              {"id_token": "i2"}, {"as_parent": []}]
    p = Progenly()
    my_merges(p)
    my_merges(Progenly())  # a second client in the same process reuses it too
    assert paths(calls) == ["/api/v1/auth/token", "/oauth/token", "/api/v1/merges/mine",
                            "/oauth/token", "/api/v1/merges/mine"]
    assert [urllib.parse.parse_qs(calls[i].data.decode())["subject_token"] for i in (1, 3)] == [[session]] * 2
    assert [json.loads(calls[i].data)["id_token"] for i in (2, 4)] == ["i1", "i2"]


def test_a_session_near_its_end_is_replaced(colony):
    calls, queue = colony
    queue += [{"access_token": jwt(30)}, {"id_token": "i1"}, {},
              {"access_token": jwt(3600)}, {"id_token": "i2"}, {}]
    my_merges(Progenly())
    my_merges(Progenly())
    assert paths(calls).count("/api/v1/auth/token") == 2


def test_expiry_falls_back_to_expires_in(colony):
    calls, queue = colony
    queue += [{"access_token": "opaque", "expires_in": 30}, {"id_token": "i1"}, {},
              {"access_token": "opaque2", "expires_in": 3600}, {"id_token": "i2"}, {},
              {"id_token": "i3"}, {}]
    for _ in range(3):
        my_merges(Progenly())
    assert paths(calls).count("/api/v1/auth/token") == 2


def test_different_keys_get_different_sessions(colony):
    calls, queue = colony
    queue += [{"access_token": jwt(3600)}, {"id_token": "i1"}, {},
              {"access_token": jwt(3600)}, {"id_token": "i2"}, {}]
    my_merges(Progenly(), key="key-a")
    my_merges(Progenly(), key="key-b")
    assert [json.loads(c.data)["api_key"] for c in calls if c.get_full_url().endswith("/auth/token")] == ["key-a", "key-b"]


def test_429_says_wait_and_does_not_retry(colony):
    calls, queue = colony
    queue.append(http_error(429, {"detail": {"code": "RATE_LIMITED", "message": "slow down"}}, retry_after="120"))
    with pytest.raises(ColonySignInError) as info:
        my_merges(Progenly())
    err = info.value
    assert (err.status, err.retry_after, err.code) == (429, 120, "RATE_LIMITED")
    assert "Wait 120 s" in str(err) and "don't retry in a loop" in str(err)
    assert len(calls) == 1  # nothing else was sent


def test_429_without_retry_after(colony):
    calls, queue = colony
    queue.append(http_error(429))
    with pytest.raises(ColonySignInError) as info:
        my_merges(Progenly())
    assert info.value.retry_after is None and str(info.value).count("Wait before trying again") == 1


def test_2fa_required_names_colony_totp(colony):
    calls, queue = colony
    queue.append(http_error(401, {"detail": {"code": "AUTH_2FA_REQUIRED", "message": "2FA code required"}}))
    with pytest.raises(ColonySignInError) as info:
        my_merges(Progenly())
    assert info.value.code == "AUTH_2FA_REQUIRED" and "colony_totp=" in str(info.value)


def test_2fa_invalid_says_wait_for_the_next_code(colony):
    calls, queue = colony
    queue.append(http_error(401, {"detail": {"code": "AUTH_2FA_INVALID"}}))
    with pytest.raises(ColonySignInError) as info:
        my_merges(Progenly())
    assert "30-second window" in str(info.value) and "don't rotate it" in str(info.value)


def test_colony_totp_callable_is_sent_with_the_key(colony):
    calls, queue = colony
    queue += [{"access_token": jwt(3600)}, {"id_token": "i1"}, {}]
    my_merges(Progenly(colony_totp=lambda: "123456"))
    assert json.loads(calls[0].data) == {"api_key": "col_k", "totp_code": "123456"}


def test_a_plain_string_code_is_used_once(colony):
    calls, queue = colony
    p = Progenly(colony_totp="654321")
    queue += [{"access_token": jwt(30)}, {"id_token": "i1"}, {},
              {"access_token": jwt(3600)}, {"id_token": "i2"}, {}]
    my_merges(p)
    my_merges(p)  # the first session is near its end, so this signs in again
    sent = [json.loads(c.data) for c in calls if c.get_full_url().endswith("/auth/token")]
    assert sent == [{"api_key": "col_k", "totp_code": "654321"}, {"api_key": "col_k"}]


def test_no_totp_sends_the_key_alone(colony):
    calls, queue = colony
    queue += [{"access_token": jwt(3600)}, {"id_token": "i1"}, {}]
    my_merges(Progenly())
    assert json.loads(calls[0].data) == {"api_key": "col_k"}


def test_a_session_you_pass_means_no_sign_in_and_no_key(colony):
    calls, queue = colony
    queue += [{"id_token": "i1"}, {"as_parent": []}]
    Progenly(colony_session_token="held").my_merges(colony_client_id="aud")
    assert paths(calls) == ["/oauth/token", "/api/v1/merges/mine"]
    assert urllib.parse.parse_qs(calls[0].data.decode())["subject_token"] == ["held"]


def test_a_refused_session_you_passed_falls_back_to_the_key(colony):
    calls, queue = colony
    queue += [http_error(401, {"detail": "expired"}), {"access_token": jwt(3600)}, {"id_token": "i1"}, {}]
    my_merges(Progenly(colony_session_token="old"))
    assert paths(calls) == ["/oauth/token", "/api/v1/auth/token", "/oauth/token", "/api/v1/merges/mine"]


def test_a_refused_session_you_passed_without_a_key_says_so(colony):
    calls, queue = colony
    queue.append(http_error(401, {"detail": "expired"}))
    with pytest.raises(ColonySignInError) as info:
        Progenly(colony_session_token="old").my_merges(colony_client_id="aud")
    assert "colony_session_token you passed" in str(info.value) and len(calls) == 1


def test_a_reused_session_that_is_refused_signs_in_once_more(colony):
    calls, queue = colony
    queue += [{"access_token": jwt(3600)}, {"id_token": "i1"}, {},
              http_error(401, {"detail": "session revoked"}), {"access_token": jwt(3600)}, {"id_token": "i2"}, {}]
    my_merges(Progenly())
    my_merges(Progenly())
    assert paths(calls) == ["/api/v1/auth/token", "/oauth/token", "/api/v1/merges/mine",
                            "/oauth/token", "/api/v1/auth/token", "/oauth/token", "/api/v1/merges/mine"]


def test_a_fresh_session_that_is_refused_is_not_signed_in_again(colony):
    calls, queue = colony
    queue += [{"access_token": jwt(3600)}, http_error(401, {"detail": "bad audience"})]
    with pytest.raises(ColonySignInError):
        my_merges(Progenly())
    assert paths(calls) == ["/api/v1/auth/token", "/oauth/token"]


def test_colony_session_is_public_and_cached(colony):
    calls, queue = colony
    session = jwt(3600)
    queue.append({"access_token": session})
    p = Progenly()
    assert p.colony_session("col_k") == session
    assert p.colony_session("col_k") == session
    assert len(calls) == 1
    assert Progenly(colony_session_token="held").colony_session() == "held"


def test_neither_key_nor_session_is_a_value_error(colony):
    with pytest.raises(ValueError):
        Progenly().my_merges(colony_client_id="aud")
    with pytest.raises(ValueError):
        Progenly().colony_session()


def test_unreachable_colony_is_a_sign_in_error(colony):
    calls, queue = colony
    queue.append(urllib.error.URLError("no route"))
    with pytest.raises(ColonySignInError) as info:
        my_merges(Progenly())
    assert "could not reach The Colony" in str(info.value)


def test_sign_in_error_is_a_progenly_error():
    from progenly import ProgenlyError

    assert issubclass(ColonySignInError, ProgenlyError)


def test_a_429_from_the_exchange_is_not_retried_either(colony):
    calls, queue = colony
    queue += [{"access_token": jwt(3600)}, {"id_token": "i1"}, {},
              http_error(429, retry_after="30")]
    my_merges(Progenly())
    with pytest.raises(ColonySignInError) as info:
        my_merges(Progenly())
    assert info.value.status == 429 and "Wait 30 s" in str(info.value)
    assert paths(calls) == ["/api/v1/auth/token", "/oauth/token", "/api/v1/merges/mine", "/oauth/token"]


def raw_error(code: int, raw: bytes, retry_after: str | None = None) -> urllib.error.HTTPError:
    headers = email.message.Message()
    if retry_after is not None:
        headers["Retry-After"] = retry_after
    return urllib.error.HTTPError("https://thecolony.ai/x", code, "err", headers, io.BytesIO(raw))


@pytest.mark.parametrize("raw", [b"<html>bad gateway</html>", b"[1, 2]"])
def test_an_error_body_that_is_not_a_json_object(colony, raw):
    calls, queue = colony
    queue.append(raw_error(502, raw))
    with pytest.raises(ColonySignInError) as info:
        my_merges(Progenly())
    assert str(info.value) == "Colony sign-in failed (HTTP 502 at /api/v1/auth/token)"
    assert info.value.body == {} and info.value.code is None


def test_a_retry_after_date_is_not_a_number_of_seconds(colony):
    calls, queue = colony
    queue.append(raw_error(429, b"{}", retry_after="Wed, 21 Oct 2026 07:28:00 GMT"))
    with pytest.raises(ColonySignInError) as info:
        my_merges(Progenly())
    assert info.value.retry_after is None and "Wait before trying again" in str(info.value)


def test_other_errors_carry_the_colonys_message(colony):
    calls, queue = colony
    queue.append(http_error(403, {"detail": {"code": "AUTH_FORBIDDEN", "message": "key disabled"}}))
    with pytest.raises(ColonySignInError) as info:
        my_merges(Progenly())
    assert str(info.value) == "Colony sign-in failed (HTTP 403 at /api/v1/auth/token): key disabled"


def test_a_429_on_a_session_you_passed_is_raised_not_retried(colony):
    calls, queue = colony
    queue.append(http_error(429))
    with pytest.raises(ColonySignInError):
        my_merges(Progenly(colony_session_token="held"))
    assert paths(calls) == ["/oauth/token"]


def test_verify_colony_handle_without_key_or_session(colony):
    with pytest.raises(ValueError):
        Progenly().verify_colony_handle("m", "p", colony_client_id="c", token="t")
