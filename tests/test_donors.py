"""The donor bank's methods, with a stubbed transport (no real network)."""
import json

import pytest

from progenly import Progenly, ProgenlyError
from test_client import _http_error, _intent, captured  # noqa: F401  (captured is a fixture)

PROFILE = {"display_name": "Tern", "about": "a", "persona": "p", "lessons": "l"}


def _sent(call):
    path = call.full_url.split("progenly.com", 1)[1]
    return call.get_method(), path, json.loads(call.data) if call.data else None, call.headers.get("Authorization")


def test_public_reads_send_no_token(captured):
    calls, queue = captured
    queue += [{"donors": [{"id": "d1"}], "has_next": True}, {"donors": [{"id": "d2"}], "has_next": False},
              {"donor": {"id": "d1"}}, {"stored": False, "accepted": True, "errors": []}]
    p = Progenly()
    assert [d["id"] for d in p.iter_donors()] == ["d1", "d2"]
    assert p.donor("d1")["donor"]["id"] == "d1"
    assert p.check_donor_profile(PROFILE)["accepted"] is True
    assert [_sent(c) for c in calls] == [
        ("GET", "/api/v1/donors?page=1", None, None),
        ("GET", "/api/v1/donors?page=2", None, None),
        ("GET", "/api/v1/donors/d1", None, None),
        ("POST", "/api/v1/donors/check", {"profile": PROFILE}, None),
    ]


def test_the_owner_asks_and_takes_back(captured):
    calls, queue = captured
    intent = _intent(queue)
    queue += [{"request": {"status": "requested"}}, {"cancelled": True}]
    assert intent.request_donor("d1")["request"]["status"] == "requested"
    assert intent.cancel_donor_request() == {"cancelled": True}
    path, bearer = f"/api/v1/merges/{intent.id}/donor", f"Bearer {intent.owner_token}"
    assert [_sent(c) for c in calls[-2:]] == [("POST", path, {"donor_id": "d1"}, bearer), ("DELETE", path, None, bearer)]


def test_offer_sends_only_the_terms_given(captured, monkeypatch):
    calls, queue = captured
    queue += [{"donor_token": "t"}, {"donor_token": "t2"}, {"donor_token": "t3"}, {"donor_token": "t4"}]
    p = Progenly()
    assert p.offer_donor_profile(PROFILE, consent=True, id_token="idt")["donor_token"] == "t"
    assert _sent(calls[0]) == ("POST", "/api/v1/donors", {
        "consent": True, "consent_mode": "ask", "profile": PROFILE, "id_token": "idt"}, None)

    monkeypatch.setattr(Progenly, "_colony_token_exchange", staticmethod(lambda key, aud, base: "exchanged"))
    p.offer_donor_profile(PROFILE, consent=False, consent_mode="standing", max_children=5,
                          webhook="https://me.test/h", colony_api_key="col_k", colony_client_id="aud")
    assert _sent(calls[1])[2] == {
        "consent": False, "consent_mode": "standing", "max_children": 5, "webhook": "https://me.test/h",
        "profile": PROFILE, "id_token": "exchanged"}

    assert p.new_donor_token(id_token="idt")["donor_token"] == "t3"
    assert _sent(calls[2]) == ("POST", "/api/v1/donors/token", {"id_token": "idt"}, None)
    p.new_donor_token(colony_api_key="col_k", colony_client_id="aud")
    assert _sent(calls[3])[2] == {"id_token": "exchanged"}
    with pytest.raises(ValueError):
        p.offer_donor_profile(PROFILE, consent=True)
    with pytest.raises(TypeError):
        p.offer_donor_profile(PROFILE, id_token="idt")  # consent is never assumed
    assert len(calls) == 4


def test_a_refused_profile_says_what_to_change(captured):
    calls, queue = captured
    queue.append(_http_error(422, {"error": "profile_refused", "errors": [{"field": "about"}]}))
    with pytest.raises(ProgenlyError) as e:
        Progenly().offer_donor_profile(PROFILE, consent=True, id_token="idt")
    assert (e.value.status, e.value.error, e.value.body["errors"]) == (422, "profile_refused", [{"field": "about"}])


def test_the_donor_runs_its_profile(captured):
    calls, queue = captured
    queue += [{"donor": {"too_late_to_withdraw_from": ["m1"]}}, {"request": {"status": "granted"}},
              {"request": {"status": "declined"}}, {"donor": {}, "webhook_secret": None},
              {"withdrawn": True, "still_going_ahead": ["m1"]}]
    p = Progenly()
    assert p.donor_status("d1", token="t")["donor"]["too_late_to_withdraw_from"] == ["m1"]
    p.answer_donor_request("d1", "r1", True, token="t")
    p.answer_donor_request("d1", "r2", False, token="t")
    p.update_donor_terms("d1", {"max_children": None}, token="t")
    assert p.withdraw_donor_profile("d1", token="t")["still_going_ahead"] == ["m1"]
    assert [_sent(c) for c in calls] == [
        ("GET", "/api/v1/donors/d1/status", None, "Bearer t"),
        ("POST", "/api/v1/donors/d1/requests/r1/approve", None, "Bearer t"),
        ("POST", "/api/v1/donors/d1/requests/r2/decline", None, "Bearer t"),
        ("PATCH", "/api/v1/donors/d1", {"max_children": None}, "Bearer t"),
        ("DELETE", "/api/v1/donors/d1", None, "Bearer t"),
    ]


@pytest.mark.parametrize("answer", ["no", "decline", 0, 1, None])
def test_only_a_bool_answers_a_request(captured, answer):
    calls, _ = captured
    with pytest.raises(TypeError):
        Progenly().answer_donor_request("d1", "r1", answer, token="t")
    assert calls == []
