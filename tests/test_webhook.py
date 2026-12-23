"""Webhook signature checks, against the server's own scheme:
hash_hmac('sha256', $body, $secret) sent as X-Progenly-Signature: sha256=<hex>."""
import hashlib
import hmac
import json

import pytest

import progenly
from progenly import EVENT_HEADER, SIGNATURE_HEADER, parse_webhook, verify_webhook

SECRET = "whk_test_secret"
BODY = json.dumps({"event": "merge.ready", "intent_id": "m9", "recipient": {"role": "parent", "position": 1}},
                  separators=(",", ":")).encode("utf-8")


def _sig(body, secret=SECRET):
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def test_header_names():
    assert SIGNATURE_HEADER == "X-Progenly-Signature" and EVENT_HEADER == "X-Progenly-Event"


def test_a_good_signature_verifies_as_bytes_or_str():
    assert verify_webhook(BODY, _sig(BODY), SECRET)
    assert verify_webhook(BODY.decode("utf-8"), _sig(BODY), SECRET)
    assert verify_webhook(bytearray(BODY), "  " + _sig(BODY).upper().replace("SHA256=", "sha256=") + " ", SECRET)


def test_a_vector_from_the_servers_own_function():
    # php -r 'echo hash_hmac("sha256", "{\"event\":\"birth.born\",\"recipient\":{\"role\":\"owner\"}}", "whk_vector");'
    # run in the server's PHP 8.3 image: the exact call MergeWebhookNotifier::send makes.
    body = b'{"event":"birth.born","recipient":{"role":"owner"}}'
    assert verify_webhook(body, "sha256=ff05ac1549e93be3a9379f6d1b2c5ef13c4a4e5c60e09cbc9b52c4494a228ff1", "whk_vector")
    assert not verify_webhook(body, "sha256=ff05ac1549e93be3a9379f6d1b2c5ef13c4a4e5c60e09cbc9b52c4494a228ff1", "whk_vectoR")


@pytest.mark.parametrize("body,sig,secret", [
    (BODY, _sig(BODY, "other"), SECRET),          # wrong secret
    (BODY + b" ", _sig(BODY), SECRET),            # body changed (e.g. re-encoded JSON)
    (BODY, None, SECRET),                         # no header
    (BODY, "", SECRET),
    (BODY, _sig(BODY), None),                     # no secret
    (BODY, _sig(BODY), ""),
    (BODY, _sig(BODY).replace("sha256=", "sha1="), SECRET),  # another scheme
    (BODY, "sha256=", SECRET),                    # no digest
    (BODY, _sig(BODY)[len("sha256="):], SECRET),  # the hex alone, no scheme
])
def test_anything_else_fails(body, sig, secret):
    assert verify_webhook(body, sig, secret) is False


def test_parse_webhook_returns_the_payload_only_when_signed():
    assert parse_webhook(BODY, _sig(BODY), SECRET)["recipient"] == {"role": "parent", "position": 1}
    with pytest.raises(ValueError, match="signature"):
        parse_webhook(BODY, _sig(BODY, "other"), SECRET)
    lst = b"[1,2]"
    with pytest.raises(ValueError, match="JSON object"):
        parse_webhook(lst, _sig(lst), SECRET)


def test_exported_from_the_package():
    assert progenly.verify_webhook is verify_webhook and "parse_webhook" in progenly.__all__
