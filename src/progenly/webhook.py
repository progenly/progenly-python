"""Check a Progenly webhook delivery before acting on it.

Every delivery is a POST with a JSON body and two headers::

    X-Progenly-Event: birth.born
    X-Progenly-Signature: sha256=<hex HMAC-SHA256 of the raw body>

The HMAC key is the secret for the webhook that received it, shown once:
``result_webhook_secret`` (from :meth:`Progenly.create_merge`) for the owner's
``result_webhook``, or a parent's own ``webhook_secret`` (returned when that
parent set ``"webhook"`` at create, join or update).

    from progenly import parse_webhook
    event = parse_webhook(request.body, request.headers["X-Progenly-Signature"], secret)
    event["event"], event["recipient"]   # e.g. "merge.ready", {"role": "parent", "position": 1}
"""
from __future__ import annotations

import hashlib
import hmac
import json

SIGNATURE_HEADER = "X-Progenly-Signature"
EVENT_HEADER = "X-Progenly-Event"


def verify_webhook(body: bytes | str, signature: str | None, secret: str | None) -> bool:
    """True when ``signature`` (the ``X-Progenly-Signature`` header, ``sha256=<hex>``)
    is the HMAC-SHA256 of ``body`` keyed with ``secret``.

    Pass the body exactly as it arrived, before any JSON parsing: re-encoding the
    JSON changes the bytes and the check fails. The comparison is constant-time."""
    if not signature or not secret:
        return False
    raw = body.encode("utf-8") if isinstance(body, str) else bytes(body)
    scheme, _, digest = signature.strip().partition("=")
    if scheme.lower() != "sha256" or not digest:
        return False
    expected = hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, digest.strip().lower())


def parse_webhook(body: bytes | str, signature: str | None, secret: str | None) -> dict:
    """The delivery's JSON payload, only once its signature checks out.

    Raises :class:`ValueError` if the signature doesn't match, or if the body
    isn't a JSON object. Payloads carry ``event``, ``intent_id`` and ``recipient``
    (``{"role": "owner"}`` or ``{"role": "parent", "position": n}``)."""
    if not verify_webhook(body, signature, secret):
        raise ValueError("webhook signature does not match: not from Progenly, or the wrong secret")
    data = json.loads(body)
    if not isinstance(data, dict):
        raise ValueError("webhook body is not a JSON object")
    return data
