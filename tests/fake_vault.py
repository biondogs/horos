"""In-memory vault backend and the shared canary scan for R2-03 tests (plan: Code layout)."""

import base64
import secrets

from horos.cred_vault import ItemMissing, Resolver, SecretBytes, VaultLocked, VaultUnreachable


class FakeVault(Resolver):
    """Items live in a dict; ``state`` is ready/locked/unreachable; ``calls`` records (op, ref), never values."""

    def __init__(self, items=None, state="ready", **kw):
        super().__init__(**kw)
        self.items = {k: bytes(v) for k, v in (items or {}).items()}
        self.state = state
        self.versions = {}
        self.calls = []
        self.explode = None

    def check(self):
        if self.state == "locked":
            raise VaultLocked()
        if self.state == "unreachable":
            raise VaultUnreachable()

    def _enter(self, op, ref):
        self.calls.append((op, ref))
        self.check()
        if self.explode is not None:
            raise self.explode

    def _get(self, ref):
        self._enter("get", ref)
        if ref not in self.items:
            raise ItemMissing()
        return SecretBytes(self.items[ref])

    def _put(self, ref, value):
        self._enter("put", ref)
        self.items[ref] = value.reveal()
        self.versions[ref] = self.versions.get(ref, 0) + 1
        return {"id": f"id-{ref}", "name": ref, "revisionDate": f"v{self.versions[ref]}"}

    def _exists(self, ref):
        self._enter("exists", ref)
        return ref in self.items


def canary():
    return "CANARY-" + secrets.token_hex(8)


def fake_pem():
    body = base64.b64encode(secrets.token_bytes(48)).decode()
    return f"-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----\n"


def forms(value):
    raw = value.encode() if isinstance(value, str) else bytes(value)
    return [raw.decode("latin-1"), base64.b64encode(raw).decode(), base64.b64encode(raw).decode().rstrip("="),
            raw.hex(), raw.hex().upper()]


def assert_no_secret(case, value, *artefacts):
    """Fail unless none of the artefacts (text or bytes) holds the value in plain, base64 or hex form, or a PEM marker."""
    for art in artefacts:
        text = art.decode("latin-1") if isinstance(art, (bytes, bytearray)) else str(art)
        for form in forms(value):
            case.assertNotIn(form, text)
        case.assertNotIn("-----BEGIN", text)
