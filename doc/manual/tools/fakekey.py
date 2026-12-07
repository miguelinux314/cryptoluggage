"""A software FIDO2 security key for the manual's examples (documentation only, never shipped).

The build machine has no hardware key, so a block marked ``@fido2`` runs the REAL ``cl`` against the test suite's
software CTAP2 authenticator (test/fake_fido2.py). The shim that starts ``cl`` in the examples' sandbox calls
``install()`` when CL_DOCS_FAKE_FIDO2 names a state file; that swaps only the USB enumeration
(``CtapHidDevice.list_devices``) for one software device, so every layer above it is the code users run. The device's
credentials are saved to the state file when the process exits, so a key enrolled by one ``cl`` call is still there
for the next one, like a real key.

Nothing in the cryptoluggage package knows about this module.
"""
import atexit
import json
import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "test"))

from cryptography.hazmat.primitives import serialization  # noqa: E402

import fake_fido2  # noqa: E402


PIN = "elephant within boa"       # the examples' default passphrase, which the runner also types at PIN prompts


class PersistentFakeKey(fake_fido2.FakeCtap2Device):
    def __init__(self, state_file: str):
        super().__init__(product_name="FIDO2 security key", aaguid=bytes(range(16)), has_pin_capability=True, pin=PIN)
        self.state_file = Path(state_file)
        if self.state_file.exists():
            self._load(json.loads(self.state_file.read_text()))
        atexit.register(self._save)

    def call(self, cmd, data=b"", event=None, on_keepalive=None):
        # A real key waits for a touch on makeCredential (0x01) and getAssertion (0x02) and says so over the
        # keepalive channel; the library then asks the user to touch it. The software key says the same, so the
        # example shows the real "Touch your security key now" prompts. Only for calls that succeed: a lookup
        # that finds no credential needs no touch on a real key either.
        result = super().call(cmd, data, event, on_keepalive)
        if on_keepalive is not None and data[:1] in (b"\x01", b"\x02") and result[:1] == b"\x00":
            from fido2.ctap import STATUS
            on_keepalive(STATUS.UPNEEDED)
        return result

    def _save(self) -> None:
        creds = {}
        for cid, c in self.credentials.items():
            creds[cid.hex()] = {
                "rp_id": c.rp_id, "user_id": c.user_id.hex(), "sign_count": c.sign_count,
                "cred_random_no_uv": c.cred_random_no_uv.hex(), "cred_random_uv": c.cred_random_uv.hex(),
                "private_key": c.private_key.private_bytes(
                    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption()).decode()}
        resident = [[rp, uid.hex(), cid.hex()] for (rp, uid), cid in self._resident_by_key.items()]
        self.state_file.write_text(json.dumps({"credentials": creds, "resident": resident}))

    def _load(self, data: dict) -> None:
        for cid, c in data["credentials"].items():
            self.credentials[bytes.fromhex(cid)] = fake_fido2._Credential(
                rp_id=c["rp_id"], user_id=bytes.fromhex(c["user_id"]), sign_count=c["sign_count"],
                private_key=serialization.load_pem_private_key(c["private_key"].encode(), None),
                cred_random_no_uv=bytes.fromhex(c["cred_random_no_uv"]),
                cred_random_uv=bytes.fromhex(c["cred_random_uv"]))
        for rp, uid, cid in data["resident"]:
            self._resident_by_key[(rp, bytes.fromhex(uid))] = bytes.fromhex(cid)


def install() -> None:
    """Make the one software key the only FIDO2 device ``cl`` can see (no-op unless CL_DOCS_FAKE_FIDO2 is set)."""
    state = os.environ.get("CL_DOCS_FAKE_FIDO2")
    if not state:
        return
    from fido2.hid import CtapHidDevice
    device = PersistentFakeKey(state)
    CtapHidDevice.list_devices = staticmethod(lambda *a, **k: [device])
