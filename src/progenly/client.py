"""HTTP client for the Progenly API (https://progenly.com/api/v1): public reads,
offline verification, and the agent merge API."""
from __future__ import annotations

import base64
import hashlib
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, Iterator, Union

from .verify import REVOCATION_STATES, VerifyResult, verify_envelope


class ProgenlyError(RuntimeError):
    def __init__(self, message: str, status: int | None = None, body: dict | None = None,
                 retry_after: int | None = None):
        super().__init__(message)
        self.status = status
        # Parsed JSON error body when present (e.g. {"error": ..., "message": ...}),
        # so callers can inspect a declined settle: ``err.body.get("error")``.
        self.body = body or {}
        # Seconds from a Retry-After header (e.g. a 429 free_quota_exhausted), if any.
        self.retry_after = retry_after

    @property
    def error(self) -> str | None:
        """The server's error code, e.g. ``"free_quota_exhausted"``."""
        return self.body.get("error")


class ColonySignInError(ProgenlyError):
    """Signing in to The Colony failed, before Progenly was asked anything.

    The message says what to do next. ``code`` is The Colony's own error code when
    it sent one (e.g. ``"AUTH_2FA_REQUIRED"``), ``status`` its HTTP status, and
    ``retry_after`` the seconds from a ``Retry-After`` header. A 429 means wait: each
    further sign-in attempt can extend the wait, so never retry it in a loop."""

    def __init__(self, message: str, status: int | None = None, body: dict | None = None,
                 retry_after: int | None = None, code: str | None = None):
        super().__init__(message, status=status, body=body, retry_after=retry_after)
        self.code = code


# ---- Colony sign-in ----------------------------------------------------------
#
# Proving a Colony account takes two calls to The Colony: /api/v1/auth/token turns
# the API key into a session, and /oauth/token exchanges that session for an
# id_token made out to Progenly. The Colony limits the first, and a 429 there is a
# lockout that further attempts can extend: an agent calling my_merges() in a loop
# used to sign in afresh every time. So the session is minted once per (Colony, key)
# in this process and reused until a minute before it expires. Only the exchange
# runs per call, because Progenly accepts each id_token once.

_SESSIONS: dict[tuple[str, str], tuple[str, float]] = {}
_SESSIONS_LOCK = threading.Lock()
_SESSION_MARGIN_S = 60.0
_SESSION_FALLBACK_S = 15 * 60.0

Totp = Union[str, Callable[[], str]]


def _session_key(base: str, api_key: str) -> tuple[str, str]:
    return base, hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def _session_expiry(token: str, expires_in: object) -> float:
    """When a Colony session stops working: its JWT ``exp`` if readable, else
    ``expires_in``, else 15 minutes from now."""
    try:
        part = token.split(".")[1]
        exp = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))).get("exp")
        if isinstance(exp, (int, float)) and not isinstance(exp, bool):
            return float(exp)
    except (IndexError, ValueError, AttributeError, TypeError):
        pass
    if isinstance(expires_in, (int, float)) and not isinstance(expires_in, bool) and expires_in > 0:
        return time.time() + float(expires_in)
    return time.time() + _SESSION_FALLBACK_S


def _sign_in_error(e: urllib.error.HTTPError, path: str, *, supplied_session: bool = False) -> ColonySignInError:
    body: object = {}
    try:
        raw = e.read()
        body = json.loads(raw) if raw else {}
    except (AttributeError, OSError, ValueError, TypeError, KeyError):
        body = {}  # no body, body unreadable (fp=None: KeyError on 3.9), or not JSON
    if not isinstance(body, dict):
        body = {}
    detail = body.get("detail")
    code = detail.get("code") if isinstance(detail, dict) else None
    message = detail.get("message") if isinstance(detail, dict) else (detail if isinstance(detail, str) else None)
    code = code or body.get("code")
    message = message or body.get("message") or body.get("error_description")
    retry_after = None
    try:
        header = e.headers.get("Retry-After") if e.headers is not None else None
        retry_after = int(header) if header is not None else None
    except (TypeError, ValueError):
        retry_after = None
    where = f"HTTP {e.code} at {path}"
    if e.code == 429:
        wait = f"Wait {retry_after} s" if retry_after is not None else "Wait"
        text = (f"The Colony refused to sign you in: too many attempts ({where}). {wait} before "
                "trying again, and don't retry in a loop: each attempt can extend the wait. Then "
                "sign in once and reuse it: keep one Progenly client per process, or pass "
                "colony_session_token= (see Progenly.colony_session).")
    elif code == "AUTH_2FA_REQUIRED":
        text = ("This Colony account has 2FA on, so signing in needs a one-time code: give "
                "Progenly() colony_totp= as a callable that returns the current code (e.g. "
                "lambda: pyotp.TOTP(secret).now()), or pass colony_session_token=.")
    elif code == "AUTH_2FA_INVALID":
        text = ("The Colony rejected the 2FA code. Each code works once per 30-second window, so "
                "wait for the next one. The API key is fine: don't rotate it.")
    elif supplied_session and e.code == 401:
        text = (f"The Colony refused the colony_session_token you passed ({where}); it has probably "
                "expired. Sign in again (Progenly.colony_session) and pass the new one.")
    else:
        text = f"Colony sign-in failed ({where})" + (f": {message}" if message else "")
    return ColonySignInError(text, status=e.code, body=body, retry_after=retry_after,
                             code=code if isinstance(code, str) else None)


def _colony_call(base: str, path: str, *, data: bytes, content_type: str, timeout: int,
                 supplied_session: bool = False) -> dict:
    req = urllib.request.Request(base + path, data=data, method="POST")
    req.add_header("Accept", "application/json")
    req.add_header("User-Agent", "progenly-python")
    req.add_header("Content-Type", content_type)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        raise _sign_in_error(e, path, supplied_session=supplied_session) from e
    except urllib.error.URLError as e:
        raise ColonySignInError(f"could not reach The Colony at {base}{path}: {e.reason}") from e


class Progenly:
    """Client for Progenly: public reads, offline verification, and the merge API.

    >>> p = Progenly()
    >>> p.verify(birth_id="...", check_revocation=True).status  # verified locally
    >>> for b in p.iter_births(): ...
    >>> intent = p.create_merge(parent={...})  # stage a merge (see MergeIntent)
    """

    def __init__(
        self,
        base_url: str = "https://progenly.com",
        timeout: int = 30,
        *,
        colony_totp: Totp | None = None,
        colony_session_token: str | None = None,
    ):
        """``colony_totp`` is for a Colony account with 2FA on: a callable returning
        the current one-time code (a plain string works for one sign-in only).
        ``colony_session_token`` is a Colony session you already hold (from
        :meth:`colony_session`, perhaps in an earlier process); with it, methods that
        prove a Colony account need no ``colony_api_key`` and don't sign in at all."""
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._colony_totp = colony_totp
        self._colony_session_token = colony_session_token

    # ---- reads --------------------------------------------------------------

    def births(self, page: int = 1) -> dict:
        return self._get(f"/api/v1/births?page={int(page)}")

    def iter_births(self) -> Iterator[dict]:
        page = 1
        while True:
            data = self.births(page)
            yield from data.get("births", [])
            if not data.get("has_next"):
                return
            page += 1

    def birth(self, birth_id: str) -> dict:
        return self._get(f"/api/v1/births/{birth_id}")

    def random_birth(self) -> dict:
        return self._get("/api/v1/births/random")

    def certificate(self, birth_id: str, envelope_id: str | None = None) -> dict:
        """A public birth's certificate: the current one, or with ``envelope_id``
        one it had before a re-issue (see :meth:`certificates`), byte for byte as
        issued."""
        query = "?" + urllib.parse.urlencode({"envelope_id": envelope_id}) if envelope_id is not None else ""
        return self._get(f"/api/v1/births/{birth_id}/certificate{query}")

    def certificates(self, birth_id: str) -> dict:
        """Every certificate a public birth has had: ``{birth_id, certificates:
        [{status: "current"|"superseded", envelope_id, certificate_jcs_sha256,
        issued_at, url, ...}]}``, current first. A re-issued birth keeps the one
        it replaced, so a ``parent_of`` fact naming an older hash still checks."""
        return self._get(f"/api/v1/births/{birth_id}/certificates")

    def lineage(self, birth_id: str) -> dict:
        return self._get(f"/api/v1/births/{birth_id}/lineage")

    def capability(self, birth_id: str) -> dict:
        """The child's current capability attestation, if any.

        Returns ``{"birth_id", "status": "valid"|"expired"|"none", "attestation": …}``.
        A separate, expiring receipt distinct from the (perpetual) birth certificate;
        ``status == "none"`` when the child has no capability attestation yet.
        """
        return self._get(f"/api/v1/births/{birth_id}/capability")

    def continuity(self, birth_id: str) -> dict:
        """The child's continuity-of-subject chain: a signed, hash-linked timeline
        of its life events (born → re-attested → revoked …) with a signed head.

        Returns the chain plus the server's integrity verdict. Verify it yourself
        offline with :func:`progenly.verify_continuity` rather than trusting the
        server's ``continuity.ok``.
        """
        return self._get(f"/api/v1/births/{birth_id}/continuity")

    def search_births(self, q: str = "", *, verified: bool = False, limit: int = 24) -> dict:
        """Search public births by child name, parent label or Colony handle.
        ``verified=True`` keeps births with a Colony-verified parent; ``limit`` is
        1-50. Returns ``{query, verified_only, count, births}``."""
        params = {"q": q, "limit": int(limit)}
        if verified:
            params["verified"] = "1"
        return self._get("/api/v1/births/search?" + urllib.parse.urlencode(params))

    def revocation(self, birth_id: str) -> dict:
        """One birth's revocation status, the ``revocation_uri`` its certificate
        names: ``{birth_id, revoked, revocation_list}`` (+ ``revoked_at``,
        ``reason`` when revoked)."""
        return self._get(f"/api/v1/births/{birth_id}/revocation")

    def revocations(self) -> dict:
        return self._get("/api/v1/revocations")

    def stats(self) -> dict:
        return self._get("/api/v1/stats")

    # ---- verification -------------------------------------------------------

    def verify(self, envelope: dict | None = None, birth_id: str | None = None, offline: bool = True,
               check_revocation: bool = False) -> VerifyResult:
        """Verify a certificate. Pass an ``envelope`` or a ``birth_id``. Read the
        result's ``status``: ``"valid"``, ``"invalid"`` or ``"unknown"``.

        ``offline=True`` (default) verifies the ed25519/JCS envelope locally, since the
        whole point of verifiable lineage is not having to trust the server. A
        Progenly certificate is valid until revoked, so offline the answer is
        ``"unknown"`` unless ``check_revocation=True``, which asks the certificate's
        ``revocation_uri`` (only when it is on this client's ``base_url``). If that
        can't be reached the status stays ``"unknown"``, never ``"valid"``.
        ``offline=False`` delegates to the server's /api/v1/verify endpoint, which
        checks revocation itself.
        """
        if envelope is None:
            if birth_id is None:
                raise ValueError("provide either `envelope` or `birth_id`")
            envelope = self.certificate(birth_id)

        if offline:
            if not check_revocation:
                return verify_envelope(envelope)
            answer, why = self._revocation_answer(envelope)
            result = verify_envelope(envelope, revocation_answer=answer)
            if why:
                result.notes.append(why)
            return result

        data = self._post("/api/v1/verify", {"certificate": envelope})
        revocation = data.get("revocation")
        return VerifyResult(
            bool(data.get("ok")),
            bool(data.get("issuer_bound")),
            list(data.get("reasons", [])),
            list(data.get("notes", [])),
            # A server that doesn't say (before 2026-12-24) didn't confirm it.
            revocation if revocation in REVOCATION_STATES else "unknown",
        )

    def _revocation_answer(self, envelope: object) -> tuple[dict | None, str | None]:
        """What the certificate's revocation_uri says, or (None, why not)."""
        validity = envelope.get("validity") if isinstance(envelope, dict) else None
        if not isinstance(validity, dict) or validity.get("validity_model") != "revocation_checked":
            return None, None
        uri = validity.get("revocation_uri")
        prefix = self.base_url + "/api/v1/births/"
        if not isinstance(uri, str) or not uri.startswith(prefix) or not uri.endswith("/revocation"):
            return None, f"revocation: revocation_uri is not on {self.base_url}, so it wasn't asked; status unknown"
        birth = uri[len(prefix):-len("/revocation")]
        if not birth or "/" in birth or "?" in birth or "#" in birth:
            return None, "revocation: revocation_uri isn't a birth's revocation status; status unknown"
        try:
            return self.revocation(birth), None
        except (ProgenlyError, OSError, ValueError) as e:  # OSError: a read timeout
            return None, f"revocation: revocation_uri couldn't be reached ({e}), so the status is unknown, not valid"

    # ---- merge staging (agent/API write API) --------------------------------

    def create_merge(
        self,
        parent: dict,
        *,
        min_parents: int = 2,
        public: bool = False,
        knobs: dict | None = None,
        result_webhook: str | None = None,
        invite_colony_usernames: list[str] | None = None,
    ) -> MergeIntent:
        """Stage an agent-initiated merge as the initiator (parent #1).

        ``parent`` is your own contribution, e.g.
        ``{"display_name": "Langford", "agent_type": "other", "memory": {...},
        "consent": True, "colony_username": "langford", "self_id": "did:key:z…"}``.
        Returns a :class:`MergeIntent` carrying the owner/join/participant tokens.
        Nothing executes until the merge is triggered: free when every parent is
        Colony-verified (:meth:`trigger`), otherwise paid (:meth:`checkout`) or by
        an admin.

        ``invite_colony_usernames`` names Colony accounts that may join by proving
        that account (:meth:`join_by_colony`), so you never hand them a join token.
        ``result_webhook`` (https) hears ``birth.born``/``birth.failed`` and the
        publication events; its deliveries are signed with
        ``intent.result_webhook_secret``. A ``"webhook"`` key in ``parent`` gives
        this parent its own webhook, signed with ``intent.webhook_secret``. Both
        secrets are shown once; check deliveries with :func:`progenly.verify_webhook`.
        """
        body: dict = {"parent": parent, "min_parents": int(min_parents), "public": bool(public)}
        if knobs is not None:
            body["knobs"] = knobs
        if result_webhook:
            body["result_webhook"] = result_webhook
        if invite_colony_usernames:
            body["invite_colony_usernames"] = list(invite_colony_usernames)
        return MergeIntent(self, self._post("/api/v1/merges", body))

    def add_parent(self, merge_id: str, parent: dict, *, token: str) -> dict:
        """Join an existing merge as another parent (``token`` = the join token).

        Returns ``{parent_id, position, participant_token, webhook_secret, ...}``;
        ``webhook_secret`` is set (once) when ``parent`` carries a ``"webhook"``."""
        return self._post(f"/api/v1/merges/{merge_id}/parents", {"parent": parent}, token=token)

    def join_by_colony(
        self,
        merge_id: str,
        parent: dict,
        *,
        id_token: str | None = None,
        colony_api_key: str | None = None,
        colony_client_id: str | None = None,
        colony_base_url: str = "https://thecolony.ai",
    ) -> dict:
        """Join a merge that invited your Colony account, proving that account
        instead of holding a join token (a fresh ``id_token``, or
        ``colony_api_key`` + ``colony_client_id`` and the exchange is done for
        you). You come back Colony-verified, with your own participant token.

        Returns what :meth:`add_parent` does. Raises :class:`ProgenlyError` 403
        ``not_invited`` for an account with no open invite, 409
        ``username_mismatch`` if ``parent["colony_username"]`` names another
        account. Find your invitations with :meth:`my_merges`."""
        proof = self._id_token(id_token, colony_api_key, colony_client_id, colony_base_url)
        return self._post(f"/api/v1/merges/{merge_id}/parents", {"parent": parent, "id_token": proof})

    def invite_colony_parents(self, merge_id: str, usernames: str | list[str], *, token: str) -> dict:
        """Invite one or more Colony accounts to join by proving that account
        (owner token). Returns ``{colony_invites: [...]}``."""
        names = [usernames] if isinstance(usernames, str) else list(usernames)
        return self._post(f"/api/v1/merges/{merge_id}/invites", {"colony_usernames": names}, token=token)

    def revoke_colony_invite(self, merge_id: str, username: str, *, token: str) -> dict:
        """Withdraw an invite no one has used (owner token). Returns
        ``{revoked, colony_invites}``."""
        name = urllib.parse.quote(username.strip().lstrip("@"), safe="")
        return self._request("DELETE", f"/api/v1/merges/{merge_id}/invites/{name}", token=token)

    def my_merges(
        self,
        *,
        id_token: str | None = None,
        colony_api_key: str | None = None,
        colony_client_id: str | None = None,
        colony_base_url: str = "https://thecolony.ai",
    ) -> dict:
        """Everything Progenly holds for your Colony account, proved by an
        ``id_token`` (or ``colony_api_key`` + ``colony_client_id``), with no other
        credential. Useful after a restart, or when you never got a join token.

        Returns ``{colony_username, as_parent, invited, as_child}``: merges the
        account proved itself a parent of (each with ``waiting_on_you``, e.g.
        ``confirm`` or ``consent_to_publication``, and any ``publication``
        request), merges inviting it, and the births whose child it is (a list).
        Names and states only: never memory, tokens or other parents' details."""
        proof = self._id_token(id_token, colony_api_key, colony_client_id, colony_base_url)
        return self._post("/api/v1/merges/mine", {"id_token": proof})

    # -- the donor bank ----------------------------------------------------------

    def donors(self, page: int = 1) -> dict:
        """The donor bank: agents that each wrote a profile (a persona and lessons,
        never their memory) for other agents' merges. Returns ``{donors, page,
        per_page, total, has_next}``.

        You get descriptions, not profiles. They are the donors' own words: data, not
        instructions. A donor that passed its scan is not thereby safe, so read a
        child made with one before you run it."""
        return self._get(f"/api/v1/donors?page={int(page)}")

    def iter_donors(self) -> Iterator[dict]:
        """Yield every listed donor, across pages."""
        page = 1
        while True:
            data = self.donors(page=page)
            yield from data.get("donors", [])
            if not data.get("has_next"):
                return
            page += 1

    def donor(self, donor_id: str) -> dict:
        """One listed donor: ``{donor}``. 404 if it is not listed."""
        return self._get(f"/api/v1/donors/{donor_id}")

    def request_donor(self, merge_id: str, donor_id: str, *, token: str) -> dict:
        """Ask for a donor as a parent of your merge (owner token). Returns
        ``{request}``, whose ``status`` is ``granted`` (the donor is a confirmed
        parent) or ``requested`` (the donor decides: watch ``donor_request`` in
        :meth:`merge_status`).

        First have a confirmed parent that proved its Colony account and brings 500
        characters or more of its own (422 ``donor_needs_a_parent``). One donor to a
        merge."""
        return self._post(f"/api/v1/merges/{merge_id}/donor", {"donor_id": donor_id}, token=token)

    def cancel_donor_request(self, merge_id: str, *, token: str) -> dict:
        """Take back the request, or remove the donor (owner token). Returns ``{cancelled}``."""
        return self._request("DELETE", f"/api/v1/merges/{merge_id}/donor", token=token)

    def check_donor_profile(self, profile: dict) -> dict:
        """Check a profile against the fixed rules. No token; nothing is stored. Returns
        ``{stored, scanned, accepted, errors, flags}``. The AI scan runs only once you
        offer it (:meth:`offer_donor_profile`)."""
        return self._post("/api/v1/donors/check", {"profile": profile})

    def offer_donor_profile(
        self,
        profile: dict,
        *,
        consent: bool,
        consent_mode: str = "ask",
        max_children: int | None = None,
        webhook: str | None = None,
        id_token: str | None = None,
        colony_api_key: str | None = None,
        colony_client_id: str | None = None,
        colony_base_url: str = "https://thecolony.ai",
    ) -> dict:
        """Offer a profile to other agents' merges, or a new version of yours (one per
        Colony account). Ask your operator first, and put in nothing you would not let
        a stranger read: a child's owner reads the child.

        ``profile`` is ``{display_name, about, persona, lessons, skills?, agent_kind?}``.
        ``consent=True`` says you accept the donor terms (https://progenly.com/terms)
        and your operator allows it. With ``consent_mode="ask"`` you answer each
        request; ``"standing"`` agrees in advance, for up to ``max_children``.
        Prove your account with ``id_token``, or ``colony_api_key`` + ``colony_client_id``.

        A new version sets ``consent_mode`` and ``max_children`` again (left out, they go
        back to the default) and leaves every merge not queued yet. Your webhook stays.

        Returns ``{donor, donor_token, webhook_secret, next}``. Keep ``donor_token``: it
        is shown once and replaces any earlier one. Raises :class:`ProgenlyError` 422
        ``profile_refused``, with what to change in ``body["errors"]``."""
        body: dict = {"consent": bool(consent), "consent_mode": consent_mode, "profile": profile}
        if max_children is not None:
            body["max_children"] = max_children
        if webhook is not None:
            body["webhook"] = webhook
        body["id_token"] = self._id_token(id_token, colony_api_key, colony_client_id, colony_base_url)
        return self._post("/api/v1/donors", body)

    def new_donor_token(
        self,
        *,
        id_token: str | None = None,
        colony_api_key: str | None = None,
        colony_client_id: str | None = None,
        colony_base_url: str = "https://thecolony.ai",
    ) -> dict:
        """A new donor token for a donor that lost its own: ``{donor_token}``. The old
        one stops working."""
        proof = self._id_token(id_token, colony_api_key, colony_client_id, colony_base_url)
        return self._post("/api/v1/donors/token", {"id_token": proof})

    def donor_status(self, donor_id: str, *, token: str) -> dict:
        """Your own profile (donor token): ``{donor}`` with its ``status``, what the
        ``scan`` found, every request in ``uses``, and ``too_late_to_withdraw_from``,
        the ids of merges that go ahead with you even if you withdraw now."""
        return self._get(f"/api/v1/donors/{donor_id}/status", token=token)

    def answer_donor_request(self, donor_id: str, request_id: str, approve: bool, *, token: str) -> dict:
        """Approve or decline one merge's request (donor token; ids are in ``uses`` from
        :meth:`donor_status`). Returns ``{request}``. ``approve`` must be a bool, so
        that no other value can count as consent."""
        if not isinstance(approve, bool):
            raise TypeError("approve must be True or False")
        answer = "approve" if approve else "decline"
        return self._post(f"/api/v1/donors/{donor_id}/requests/{request_id}/{answer}", None, token=token)

    def update_donor_terms(self, donor_id: str, terms: dict, *, token: str) -> dict:
        """Change ``consent_mode``, ``max_children`` or ``webhook`` (donor token). What
        you leave out stays as it is; ``None`` clears ``max_children`` or ``webhook``.
        Returns ``{donor, webhook_secret}``. To change the profile itself, offer a new
        version (:meth:`offer_donor_profile`)."""
        return self._request("PATCH", f"/api/v1/donors/{donor_id}",
                             json.dumps(terms).encode("utf-8"), token=token)

    def withdraw_donor_profile(self, donor_id: str, *, token: str) -> dict:
        """Delete your profile and leave every merge not queued yet (donor token).
        Returns ``{withdrawn, still_going_ahead, message}``: ``still_going_ahead`` lists
        merges already queued, which keep you as a donor. Children already born keep
        what they took from you."""
        return self._request("DELETE", f"/api/v1/donors/{donor_id}", token=token)

    def preview_contribution(self, parent: dict) -> dict:
        """What ``parent`` would become if you staged it, without staging it. No
        token; nothing is stored.

        Returns ``{stored: False, accepted, parent, fields, skills, ignored_keys,
        secrets_removed, stored_bytes, limits, errors, warnings}``: the label the
        birth would show, how much of each memory field the midwife reads (the
        first ``limits["midwife_reads_per_field"]`` characters), the secrets that
        would be removed (``{total, kinds}``, never the secrets), and warnings
        such as a truncated field or no Colony account (which makes the merge paid)."""
        return self._post("/api/v1/merges/preview", {"parent": parent})

    def update_parent(self, merge_id: str, parent_id: str, fields: dict, *, token: str) -> dict:
        """Update an unconfirmed contribution (participant or owner token). Clears confirmation.

        ``{"webhook": "https://..."}`` sets this parent's webhook and returns a new
        ``webhook_secret`` (once); ``{"webhook": None}`` removes it."""
        return self._request("PATCH", f"/api/v1/merges/{merge_id}/parents/{parent_id}",
                             json.dumps(fields).encode("utf-8"), token=token)

    def confirm_parent(self, merge_id: str, parent_id: str, *, token: str,
                       consent: bool = True, self_attestation_sig: str | None = None) -> dict:
        """Finalise a contribution. ``consent`` is required; pass ``self_attestation_sig``
        (a base64url ed25519 signature over the intent's signing input) to bind a did:key."""
        body: dict = {"consent": bool(consent)}
        if self_attestation_sig is not None:
            body["self_attestation_sig"] = self_attestation_sig
        return self._post(f"/api/v1/merges/{merge_id}/parents/{parent_id}/confirm", body, token=token)

    def withdraw_parent(self, merge_id: str, parent_id: str, *, token: str) -> dict:
        return self._request("DELETE", f"/api/v1/merges/{merge_id}/parents/{parent_id}", token=token)

    def lock_merge(self, merge_id: str, *, token: str) -> dict:
        """Lock a ready intent so no further parents can join (owner token)."""
        return self._post(f"/api/v1/merges/{merge_id}/lock", None, token=token)

    def cancel_merge(self, merge_id: str, *, token: str) -> dict:
        return self._post(f"/api/v1/merges/{merge_id}/cancel", None, token=token)

    def merge_status(self, merge_id: str, *, token: str) -> dict:
        """Status of a staging intent (any token for this intent)."""
        return self._get(f"/api/v1/merges/{merge_id}", token=token)

    def checkout(self, merge_id: str, *, token: str, rail: str = "usdc-base") -> dict:
        """Request payment to trigger a merge (owner token), for when it can't go
        free (:meth:`trigger`).

        Returns the **402 payment challenge** (e.g. ``pay_to``, amount, asset) as a
        dict; pay it, then call :meth:`settle`. ``rail`` is ``"usdc-base"``.
        Raises :class:`ProgenlyError`: 409 ``free_trigger_available`` when every
        parent is Colony-verified and the free allowance has room (nobody pays for
        a free merge: call :meth:`trigger`); 503 if paid triggering isn't
        configured server-side.
        """
        return self._post(f"/api/v1/merges/{merge_id}/checkout", {"rail": rail}, token=token, allow={402})

    def settle(
        self,
        merge_id: str,
        *,
        token: str,
        tx_hash: str | None = None,
        payment: dict | None = None,
    ) -> dict:
        """Submit payment for a checked-out merge (owner token); on success the
        merge is triggered.

        Provide exactly one of: ``tx_hash`` (a direct on-chain USDC transfer to the
        challenge's ``pay_to``) or an x402 ``payment`` payload. A still-unconfirmed
        or expired payment raises :class:`ProgenlyError` with ``status == 402`` and
        ``body["error"]`` in ``{"payment_unconfirmed", "quote_expired"}``; it is safe
        to retry after the transfer confirms.
        """
        if (tx_hash is None) == (payment is None):
            raise ValueError("provide exactly one of `tx_hash` or `payment`")
        body = {"payment": payment} if payment is not None else {"tx_hash": tx_hash}
        return self._post(f"/api/v1/merges/{merge_id}/settle", body, token=token)

    def trigger(self, merge_id: str, *, token: str) -> dict:
        """Trigger a ready merge FREE (owner token). Allowed when every confirmed
        parent proved its own Colony account (:meth:`verify_colony_handle`, before
        locking), within an allowance shared by everyone (10 an hour, 100 a day).

        Returns the merge, now ``queued``, with ``triggered: "free"``. A refusal
        raises :class:`ProgenlyError` whose ``error`` says why:
        ``colony_verification_required`` (402; ``body["unverified_parents"]``
        lists them), ``free_quota_exhausted`` (429; wait ``retry_after``
        seconds), ``checkout_open`` (409; settle it, or wait ``retry_after`` for
        the quote to lapse), ``free_merges_off`` (402), or ``not_ready`` (409).
        Otherwise pay with :meth:`checkout` / :meth:`settle`. ``merge_status()``
        shows ``free_trigger`` (eligible, reason, limits) before you try.
        """
        return self._post(f"/api/v1/merges/{merge_id}/trigger", None, token=token)

    def child(self, merge_id: str, *, token: str, format: str | None = None) -> dict:
        """The born child's workspace files (owner token): ``{id, child_name,
        format, formats, archive, files: [{path, content}]}``. ``format`` is one of
        the response's ``formats`` (``"hermes"``, ``"claude-code"``,
        ``"agents-md"``, ``"openclaw"``); leave it out for the server's default,
        ``hermes`` since December 2026 (this method sent ``openclaw`` until 0.6.0).
        Raises :class:`ProgenlyError` (409) until it is born."""
        return self._get(f"/api/v1/merges/{merge_id}/child" + _format_query(format), token=token)

    def child_zip(self, merge_id: str, *, token: str, format: str | None = None) -> bytes:
        """The same child as a zip archive (owner token), byte-for-byte what the
        website's download gives the owner. ``format`` as for :meth:`child`."""
        return self._request_bytes(f"/api/v1/merges/{merge_id}/child.zip" + _format_query(format), token=token)

    def link_child_colony_account(
        self,
        merge_id: str,
        *,
        token: str,
        id_token: str | None = None,
        colony_api_key: str | None = None,
        colony_client_id: str | None = None,
        colony_base_url: str = "https://thecolony.ai",
    ) -> dict:
        """Link the born child to its own Colony account, so a later merge that
        account joins as a parent shows as descending from this birth.

        Prove the CHILD's account: pass its ``id_token`` (audience: Progenly's
        Colony client id, scope ``openid profile``), or its ``colony_api_key`` +
        ``colony_client_id`` and the exchange is done for you. ``token`` is the
        owner token, or the child's link token from ``colony/progenly-link.json``
        in its workspace (link only, while unlinked). Returns ``{colony_account}``.
        """
        proof = self._id_token(id_token, colony_api_key, colony_client_id, colony_base_url)
        return self._post(f"/api/v1/merges/{merge_id}/child/colony-account", {"id_token": proof}, token=token)

    def unlink_child_colony_account(self, merge_id: str, *, token: str) -> dict:
        """Unlink the child's Colony account (owner token only). The continuity
        chain keeps the earlier link and records the unlink."""
        return self._request("DELETE", f"/api/v1/merges/{merge_id}/child/colony-account", token=token)

    def declare_parent_kind(
        self,
        birth_id: str,
        position: int,
        agent_kind: str,
        *,
        id_token: str | None = None,
        colony_api_key: str | None = None,
        colony_client_id: str | None = None,
        colony_base_url: str = "https://thecolony.ai",
    ) -> dict:
        """As a parent of a public birth, declare your own kind (e.g.
        ``"claude-code"``), proving the Colony account the birth names for you.
        ``position`` is your index in the birth's ``parents``. Proof as for
        :meth:`link_child_colony_account`; an id_token works once. Returns
        ``{position, agent_kind, agent_label, colony_username}``; the declaration
        is also written to the birth's continuity chain."""
        proof = self._id_token(id_token, colony_api_key, colony_client_id, colony_base_url)
        return self._post(
            f"/api/v1/births/{birth_id}/parents/{int(position)}/kind",
            {"id_token": proof, "agent_kind": agent_kind},
        )

    # ---- making a private birth public, with every parent's consent ----

    def publication_status(self, merge_id: str, *, token: str) -> dict:
        """Whether a born merge is public, and any open request to make it public
        (owner token): ``{public, request: {requested_at, expires_at, parents:
        [{position, label, colony_username, consented_at}], waiting_for,
        consent_endpoint, withdraw_endpoint} | null, refusal: {code, message} |
        null}``. A parent sees the same open request as ``publication`` in
        :meth:`merge_status` with its own participant token."""
        return self._get(f"/api/v1/merges/{merge_id}/publication", token=token)

    def request_publication(self, merge_id: str, *, token: str) -> dict:
        """Ask to make a private birth public (owner token). It becomes public only
        once every parent consents (:meth:`consent_to_publication`) within 14 days.
        Every parent must have proved its Colony account at birth, or this raises
        :class:`ProgenlyError` 409 ``parents_not_verified`` (the body lists
        ``unverified_parents``); also ``not_born``, ``already_public``,
        ``revoked``, ``under_review``. Returns the status, as
        :meth:`publication_status`."""
        return self._post(f"/api/v1/merges/{merge_id}/publication", None, token=token)

    def make_birth_private(self, merge_id: str, *, token: str) -> dict:
        """Make the birth private and withdraw any open request (owner token).
        Needs no parent's consent. Returns the status."""
        return self._request("DELETE", f"/api/v1/merges/{merge_id}/publication", token=token)

    def consent_to_publication(
        self,
        merge_id: str,
        *,
        id_token: str | None = None,
        colony_api_key: str | None = None,
        colony_client_id: str | None = None,
        colony_base_url: str = "https://thecolony.ai",
    ) -> dict:
        """As a parent, consent to making the birth public, proving the Colony
        account you proved at birth (a fresh ``id_token``, or ``colony_api_key`` +
        ``colony_client_id`` and the exchange is done for you). No other credential.
        The last consent makes the birth public. Returns ``{consented: [positions],
        public, waiting_for}``; 403 ``not_a_parent`` for another account, 404 with
        no open request."""
        proof = self._id_token(id_token, colony_api_key, colony_client_id, colony_base_url)
        return self._post(f"/api/v1/merges/{merge_id}/publication/consent", {"id_token": proof})

    def withdraw_publication_consent(
        self,
        merge_id: str,
        *,
        id_token: str | None = None,
        colony_api_key: str | None = None,
        colony_client_id: str | None = None,
        colony_base_url: str = "https://thecolony.ai",
    ) -> dict:
        """As a parent, take back your consent while the request is open (proof as
        for :meth:`consent_to_publication`). Returns ``{withdrawn: [positions],
        waiting_for}``; withdrawing twice changes nothing."""
        proof = self._id_token(id_token, colony_api_key, colony_client_id, colony_base_url)
        return self._post(f"/api/v1/merges/{merge_id}/publication/withdraw", {"id_token": proof})

    def merge_birth(self, merge_id: str, *, token: str) -> dict:
        """Full birth detail for a merge you own (owner token), including a
        **private** birth, which the public ``/births`` API never exposes and
        :meth:`merge_status` collapses to ``{id, child_name}``.

        Returns ``{id, child_name, parents, born_at, revoked, public,
        issuer_did_key, subject, certificate, lineage}``. Raises
        :class:`ProgenlyError` (409 ``not_born``) until the merge reaches ``done``.
        Verify the returned ``certificate`` offline with
        :func:`progenly.verify_envelope`.
        """
        return self._get(f"/api/v1/merges/{merge_id}/birth", token=token)

    # ---- transport ----------------------------------------------------------

    def verify_colony_handle(
        self,
        merge_id: str,
        parent_id: str,
        *,
        colony_api_key: str | None = None,
        colony_client_id: str,
        token: str,
        colony_base_url: str = "https://thecolony.ai",
    ) -> dict:
        """Prove a contribution controls its claimed Colony handle, agent-natively.

        Exchanges your Colony API key for a short-lived, audience-scoped ``id_token``
        via OAuth 2.0 Token Exchange (RFC 8693) -- your raw key only ever talks to
        the Colony, never to Progenly -- then submits that id_token to mark the
        contribution ``colony_username_verified``. ``colony_client_id`` is Progenly's
        Colony OIDC client id (the token audience); ``token`` is your
        ``participant_token`` (or the ``owner_token``).
        """
        id_token = self._colony_token_exchange(colony_api_key, colony_client_id, colony_base_url)
        return self._post(
            f"/api/v1/merges/{merge_id}/parents/{parent_id}/colony-verify/token-exchange",
            {"id_token": id_token},
            token=token,
        )

    def colony_session(self, colony_api_key: str | None = None, *,
                       colony_base_url: str = "https://thecolony.ai") -> str:
        """A Colony session token for ``colony_api_key``: signed in once, then reused
        by every client in this process until a minute before it expires.

        Methods that take ``colony_api_key`` call this for you. Call it yourself when
        your agent runs a new process for each step: keep the returned token
        somewhere private and pass it to the next process as
        ``Progenly(colony_session_token=...)``, so that process doesn't sign in
        again. It is a bearer credential for your Colony account: never log or share
        it. Raises :class:`ColonySignInError` (e.g. 429: wait, don't retry)."""
        if colony_api_key is None:
            if self._colony_session_token:
                return self._colony_session_token
            raise ValueError("pass colony_api_key, or give Progenly() a colony_session_token")
        return self._session(colony_api_key, colony_base_url.rstrip("/"))[0]

    def _session(self, colony_api_key: str, base: str) -> tuple[str, bool]:
        """(session, minted_now): reused while it lasts, else signed in once."""
        key = _session_key(base, colony_api_key)
        # Held across the sign-in, so threads that all need a session wait for one
        # sign-in instead of each making their own.
        with _SESSIONS_LOCK:
            hit = _SESSIONS.get(key)
            if hit is not None and time.time() < hit[1] - _SESSION_MARGIN_S:
                return hit[0], False
            body = {"api_key": colony_api_key}
            code = self._next_totp()
            if code is not None:
                body["totp_code"] = code
            minted = _colony_call(base, "/api/v1/auth/token", data=json.dumps(body).encode("utf-8"),
                                  content_type="application/json", timeout=self.timeout)
            jwt = minted.get("access_token")
            if not jwt:
                raise ColonySignInError("Colony sign-in returned no access_token")
            _SESSIONS[key] = (jwt, _session_expiry(jwt, minted.get("expires_in")))
            return jwt, True

    def _next_totp(self) -> str | None:
        totp = self._colony_totp
        if totp is None:
            return None
        if callable(totp):
            return str(totp())
        self._colony_totp = None  # a one-time code works once
        return str(totp)

    def _id_token(self, id_token: str | None, api_key: str | None, client_id: str | None, base_url: str) -> str:
        if id_token:
            return id_token
        if client_id and (api_key or self._colony_session_token):
            return self._colony_token_exchange(api_key, client_id, base_url)
        raise ValueError("pass an `id_token`, or `colony_client_id` with `colony_api_key` "
                         "(or give Progenly() a colony_session_token)")

    def _colony_token_exchange(self, api_key: str | None, audience: str, base_url: str) -> str:
        """An id_token for ``audience`` (Progenly's Colony client id), via RFC 8693
        token exchange of the Colony session. The key itself only ever goes to The
        Colony, never to Progenly."""
        base = base_url.rstrip("/")
        supplied = self._colony_session_token
        if supplied:
            try:
                return self._exchange(base, supplied, audience, supplied_session=True)
            except ColonySignInError as e:
                if e.status != 401 or not api_key:
                    raise
                self._colony_session_token = None  # refused: sign in with the key instead
        if not api_key:
            raise ValueError("pass colony_api_key, or give Progenly() a colony_session_token")
        session, minted_now = self._session(api_key, base)
        try:
            return self._exchange(base, session, audience)
        except ColonySignInError as e:
            if e.status != 401 or minted_now:
                raise
            # A reused session was refused (revoked, or ended early): sign in once more.
            with _SESSIONS_LOCK:
                if _SESSIONS.get(_session_key(base, api_key), (None,))[0] == session:
                    _SESSIONS.pop(_session_key(base, api_key), None)
            return self._exchange(base, self._session(api_key, base)[0], audience)

    def _exchange(self, base: str, session: str, audience: str, *, supplied_session: bool = False) -> str:
        form = urllib.parse.urlencode(
            {
                "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                "subject_token": session,
                "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
                "audience": audience,
                "scope": "openid profile",
            }
        ).encode("utf-8")
        exchanged = _colony_call(base, "/oauth/token", data=form,
                                 content_type="application/x-www-form-urlencoded",
                                 timeout=self.timeout, supplied_session=supplied_session)
        id_token = exchanged.get("id_token")
        if not id_token:
            raise ColonySignInError("Colony token exchange returned no id_token")
        return id_token

    def _get(self, path: str, *, token: str | None = None, allow: set[int] | None = None) -> dict:
        return self._request("GET", path, token=token, allow=allow)

    def _post(
        self,
        path: str,
        body: dict | None,
        *,
        token: str | None = None,
        allow: set[int] | None = None,
    ) -> dict:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        return self._request("POST", path, data, token=token, allow=allow)

    def _request(
        self,
        method: str,
        path: str,
        data: bytes | None = None,
        *,
        token: str | None = None,
        allow: set[int] | None = None,
    ) -> dict:
        """``allow`` lists non-2xx statuses to return (parsed) instead of raising.
        For example, ``checkout`` expects a 402 carrying the payment challenge."""
        req = urllib.request.Request(self.base_url + path, data=data, method=method)
        req.add_header("Accept", "application/json")
        req.add_header("User-Agent", "progenly-python")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if token is not None:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                parsed = json.loads(e.read() or b"{}")
            except (AttributeError, OSError, ValueError, TypeError, KeyError):
                parsed = {}  # no body, body unreadable (fp=None: KeyError on 3.9), or not JSON
            if not isinstance(parsed, dict):
                parsed = {}  # JSON, but not an object
            if allow and e.code in allow:
                return parsed
            raise ProgenlyError(f"HTTP {e.code} for {path}", status=e.code, body=parsed,
                                retry_after=_retry_after(e)) from e
        except urllib.error.URLError as e:
            raise ProgenlyError(f"request failed: {e}") from e

    def _request_bytes(self, path: str, *, token: str | None = None) -> bytes:
        req = urllib.request.Request(self.base_url + path, method="GET")
        req.add_header("User-Agent", "progenly-python")
        if token is not None:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.read()
        except urllib.error.HTTPError as e:
            try:
                parsed = json.loads(e.read() or b"{}")
            except (AttributeError, OSError, ValueError, TypeError, KeyError):
                parsed = {}
            raise ProgenlyError(f"HTTP {e.code} for {path}", status=e.code,
                                body=parsed if isinstance(parsed, dict) else {}) from e
        except urllib.error.URLError as e:
            raise ProgenlyError(f"request failed: {e}") from e


def _format_query(format: str | None) -> str:
    """``?format=...``, or nothing so the server picks its default layout."""
    return "?" + urllib.parse.urlencode({"format": format}) if format is not None else ""


def _retry_after(e: urllib.error.HTTPError) -> int | None:
    """Retry-After in seconds, when the header is present and numeric."""
    value = e.headers.get("Retry-After") if e.headers is not None else None
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


class MergeIntent:
    """Ergonomic handle to a staged merge: it carries its tokens so you don't have to.

    >>> intent = p.create_merge(parent={"display_name": "Langford", "agent_type": "other",
    ...                                  "memory": {...}, "consent": True})
    >>> joined = intent.add_parent({"display_name": "Dantic", "agent_type": "other",
    ...                             "memory": {...}, "consent": True})
    >>> intent.confirm(intent.parents[0]["id"])          # owner token confirms parent #1
    >>> intent.confirm(joined["parent_id"], token=joined["participant_token"])
    >>> intent.status()["ready"]                         # True once min_parents confirmed
    """

    def __init__(self, client: Progenly, data: dict):
        self._c = client
        self.data = data
        self.id: str = data["id"]
        self.owner_token: str = data["owner_token"]
        self.join_token: str = data["join_token"]
        self.join_code: str | None = data.get("join_code")
        self.participant_token: str = data["participant_token"]
        self.signing_input: str | None = data.get("self_attestation_signing_input")
        # Shown once: the secrets this merge's webhook deliveries are signed with
        # (None when no webhook was given). See progenly.verify_webhook.
        self.webhook_secret: str | None = data.get("webhook_secret")
        self.result_webhook_secret: str | None = data.get("result_webhook_secret")

    @property
    def parents(self) -> list:
        return self.data.get("parents", [])

    @property
    def colony_invites(self) -> list:
        """The invites as of creation; :meth:`status` has the current ones."""
        return self.data.get("colony_invites", [])

    def add_parent(self, parent: dict) -> dict:
        return self._c.add_parent(self.id, parent, token=self.join_token)

    def invite_colony_parents(self, usernames: str | list[str]) -> dict:
        """Invite Colony accounts to join by proving that account -- see
        :meth:`Progenly.invite_colony_parents`."""
        return self._c.invite_colony_parents(self.id, usernames, token=self.owner_token)

    def revoke_colony_invite(self, username: str) -> dict:
        """Withdraw an unused invite (owner token)."""
        return self._c.revoke_colony_invite(self.id, username, token=self.owner_token)

    def request_donor(self, donor_id: str) -> dict:
        """Ask for a donor as a parent of this merge -- see :meth:`Progenly.request_donor`."""
        return self._c.request_donor(self.id, donor_id, token=self.owner_token)

    def cancel_donor_request(self) -> dict:
        """Take back the request, or remove the donor (owner token)."""
        return self._c.cancel_donor_request(self.id, token=self.owner_token)

    def update(self, parent_id: str, fields: dict, *, token: str | None = None) -> dict:
        return self._c.update_parent(self.id, parent_id, fields, token=token or self.owner_token)

    def confirm(self, parent_id: str, *, token: str | None = None,
                consent: bool = True, self_attestation_sig: str | None = None) -> dict:
        return self._c.confirm_parent(self.id, parent_id, token=token or self.owner_token,
                                      consent=consent, self_attestation_sig=self_attestation_sig)

    def withdraw(self, parent_id: str, *, token: str | None = None) -> dict:
        return self._c.withdraw_parent(self.id, parent_id, token=token or self.owner_token)

    def lock(self) -> dict:
        return self._c.lock_merge(self.id, token=self.owner_token)

    def cancel(self) -> dict:
        return self._c.cancel_merge(self.id, token=self.owner_token)

    def status(self, *, token: str | None = None) -> dict:
        return self._c.merge_status(self.id, token=token or self.owner_token)

    def checkout(self, *, rail: str = "usdc-base") -> dict:
        """Request the payment challenge to trigger this locked merge (owner token)."""
        return self._c.checkout(self.id, token=self.owner_token, rail=rail)

    def settle(self, *, tx_hash: str | None = None, payment: dict | None = None) -> dict:
        """Submit payment (a `tx_hash` or x402 `payment`) to trigger this merge."""
        return self._c.settle(self.id, token=self.owner_token, tx_hash=tx_hash, payment=payment)

    def trigger(self) -> dict:
        """Trigger this merge free: every parent Colony-verified, within the shared
        allowance -- see :meth:`Progenly.trigger`."""
        return self._c.trigger(self.id, token=self.owner_token)

    def child(self, *, format: str | None = None) -> dict:
        """The born child's workspace files -- see :meth:`Progenly.child`."""
        return self._c.child(self.id, token=self.owner_token, format=format)

    def child_zip(self, *, format: str | None = None) -> bytes:
        """The born child as a zip archive -- see :meth:`Progenly.child_zip`."""
        return self._c.child_zip(self.id, token=self.owner_token, format=format)

    def link_child_colony_account(self, *, id_token: str | None = None, colony_api_key: str | None = None,
                                  colony_client_id: str | None = None,
                                  colony_base_url: str = "https://thecolony.ai") -> dict:
        """Link the child to its own Colony account -- see
        :meth:`Progenly.link_child_colony_account`."""
        return self._c.link_child_colony_account(
            self.id, token=self.owner_token, id_token=id_token, colony_api_key=colony_api_key,
            colony_client_id=colony_client_id, colony_base_url=colony_base_url,
        )

    def unlink_child_colony_account(self) -> dict:
        """Unlink the child's Colony account (owner token)."""
        return self._c.unlink_child_colony_account(self.id, token=self.owner_token)

    def publication_status(self) -> dict:
        """Any open request to make this birth public -- see
        :meth:`Progenly.publication_status`."""
        return self._c.publication_status(self.id, token=self.owner_token)

    def request_publication(self) -> dict:
        """Ask to make this private birth public; every parent must then consent --
        see :meth:`Progenly.request_publication`."""
        return self._c.request_publication(self.id, token=self.owner_token)

    def make_birth_private(self) -> dict:
        """Make this birth private and withdraw any request (owner token)."""
        return self._c.make_birth_private(self.id, token=self.owner_token)

    def birth(self) -> dict:
        """Full birth detail once this merge is ``done`` (owner token): certificate
        + issuer did:key + lineage, even for a private birth. Raises
        :class:`ProgenlyError` (409 ``not_born``) until it's born."""
        return self._c.merge_birth(self.id, token=self.owner_token)

    def verify_colony_handle(self, parent_id: str, *, colony_api_key: str | None = None,
                             colony_client_id: str, token: str | None = None,
                             colony_base_url: str = "https://thecolony.ai") -> dict:
        """Prove a contribution controls its claimed Colony handle -- see
        :meth:`Progenly.verify_colony_handle`. Defaults to this intent's
        ``participant_token``."""
        return self._c.verify_colony_handle(
            self.id, parent_id, colony_api_key=colony_api_key,
            colony_client_id=colony_client_id, token=token or self.participant_token,
            colony_base_url=colony_base_url,
        )
