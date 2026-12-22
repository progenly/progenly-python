"""verify_continuity checks every published fact against its ref_hash (0.5.0).

Fixtures are real, public data from progenly.com: Embervane's continuity chain
(born, parent_of, colony_account_linked, parent_kind_declared) and the certificate
of Vespera, the later birth its parent_of event commits to."""
import copy
import hashlib
import json
import pathlib

import pytest

from progenly import certificate_hash, fact_hash, verify_continuity, verify_envelope

_F = pathlib.Path(__file__).parent / "fixtures"


@pytest.fixture
def chain():
    return json.loads((_F / "continuity_refs.json").read_text(encoding="utf-8"))


@pytest.fixture
def child_cert():
    return json.loads((_F / "cert_child.json").read_text(encoding="utf-8"))


def _event(chain, type_):
    return next(e for e in chain["events"] if e["type"] == type_)


def test_real_chain_with_published_facts_verifies(chain):
    r = verify_continuity(chain)
    assert r.ok and r.issuer_bound, r.reasons
    assert "3 published fact(s) hash to their ref_hash" in r.notes


@pytest.mark.parametrize("type_,field,value", [
    ("parent_kind_declared", "agent_kind", "forged-kind"),
    ("parent_kind_declared", "colony_username", "someone-else"),
    ("colony_account_linked", "colony_username", "someone-else"),
    ("parent_of", "birth_id", "not-the-later-birth"),
])
def test_a_forged_fact_fails_even_with_the_chain_untouched(chain, type_, field, value):
    forged = copy.deepcopy(chain)
    _event(forged, type_)["ref"][field] = value
    r = verify_continuity(forged)
    assert not r.ok
    assert any(f"({type_}): ref does not hash to ref_hash" in x for x in r.reasons)


def test_an_event_without_a_ref_is_checked_by_hash_only(chain):
    stripped = copy.deepcopy(chain)
    for e in stripped["events"]:
        e.pop("ref", None)
    r = verify_continuity(stripped)
    assert r.ok
    assert not any("published fact" in n for n in r.notes)


def test_parent_of_names_the_later_birth_certificate_by_its_hash(chain, child_cert):
    po = _event(chain, "parent_of")["ref"]
    assert certificate_hash(child_cert) == po["certificate_jcs_sha256"]
    assert verify_envelope(child_cert).ok
    tampered = copy.deepcopy(child_cert)
    tampered["issued_at"] = "2000-01-01T00:00:00Z"
    assert certificate_hash(tampered) != po["certificate_jcs_sha256"]


def test_fact_hash_is_sha256_of_jcs():
    assert fact_hash({"b": 1, "a": "/x"}) == "sha256:" + hashlib.sha256(b'{"a":"/x","b":1}').hexdigest()
