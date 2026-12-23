"""Progenly: a Python client for the public Progenly API, with offline lineage verification.

    from progenly import Progenly
    p = Progenly()
    print(p.verify(birth_id="...", check_revocation=True).status)  # verified locally: "valid"
    for birth in p.iter_births():
        print(birth["child_name"])
"""
from .attest import did_key_from_seed, generate_keypair, sign_attestation
from .client import ColonySignInError, MergeIntent, Progenly, ProgenlyError
from .webhook import EVENT_HEADER, SIGNATURE_HEADER, parse_webhook, verify_webhook
from .verify import (
    CONTINUITY_GENESIS,
    REVOCATION_STATES,
    VerifyResult,
    canonicalize,
    certificate_hash,
    fact_hash,
    public_key_from_did_key,
    verify_continuity,
    verify_envelope,
)

__version__ = "0.7.1"
__all__ = [
    "Progenly",
    "MergeIntent",
    "ProgenlyError",
    "ColonySignInError",
    "VerifyResult",
    "REVOCATION_STATES",
    "verify_envelope",
    "verify_continuity",
    "CONTINUITY_GENESIS",
    "canonicalize",
    "fact_hash",
    "certificate_hash",
    "public_key_from_did_key",
    "generate_keypair",
    "did_key_from_seed",
    "sign_attestation",
    "verify_webhook",
    "parse_webhook",
    "SIGNATURE_HEADER",
    "EVENT_HEADER",
    "__version__",
]
