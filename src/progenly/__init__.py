"""Progenly: a Python client for the public Progenly API, with offline lineage verification.

    from progenly import Progenly
    p = Progenly()
    print(p.verify(birth_id="...").ok)   # verified locally, with no trust in the server
    for birth in p.iter_births():
        print(birth["child_name"])
"""
from .attest import did_key_from_seed, generate_keypair, sign_attestation
from .client import MergeIntent, Progenly, ProgenlyError
from .webhook import EVENT_HEADER, SIGNATURE_HEADER, parse_webhook, verify_webhook
from .verify import (
    CONTINUITY_GENESIS,
    VerifyResult,
    canonicalize,
    certificate_hash,
    fact_hash,
    public_key_from_did_key,
    verify_continuity,
    verify_envelope,
)

__version__ = "0.7.0"
__all__ = [
    "Progenly",
    "MergeIntent",
    "ProgenlyError",
    "VerifyResult",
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
