from . import luggage
from .luggage import Luggage
from .luggage import LuggageParams
from .luggage import LuggageInUseError
from .luggage import BadPasswordOrCorruptedException
from .luggage import BadPathException
from .luggage import InvalidLuggageParamsError
from .luggage import LowMemoryKdfWarning
from .luggage import LuggageIntegrityError
from .luggage import PossibleRollbackDetected
from .luggage import KeyslotError
from .luggage import KeyslotFactor
from .luggage import AEADKeyslotFactor
from .luggage import PassphraseFactor
from .luggage import verify_identity_signature
from . import model
from .model import Node
from .model import File
from .model import Dir
import importlib.metadata

try:
    __version__ = importlib.metadata.version("cryptoluggage")
except importlib.metadata.PackageNotFoundError:
    __version__ = "unknown"


def keyslot_kinds(path, check_here=True):
    """What the file's keyslots are, without any passphrase and without touching a device:
    {"keyslots": [{"kind": "passphrase" | "fido2" | "tpm2", "needs_pin": True | False | None,
    "unlockable_here": True | False | None}, ...], "counts": {kind: n}} in file order, or None if
    the file cannot be read as a format_version >= 2 Luggage. needs_pin is the file's own
    unauthenticated hint (None if absent). unlockable_here (skipped, None, when check_here is
    False): passphrase always True; tpm2 True if a TPM route exists on this machine; fido2 True
    if exactly one security key is connected (it only lists devices - no touch, no PIN).
    Never raises; contains no secret."""
    slots = Luggage.public_keyslots(path)
    if slots is None:
        return None
    here = {}
    if check_here:
        kinds = {slot["kind"] for slot in slots}
        here["passphrase"] = True
        if "tpm2" in kinds:
            try:
                from . import tpm_keyslot
                here["tpm2"] = tpm_keyslot.select_backend() is not None
            except Exception:
                here["tpm2"] = None
        if "fido2" in kinds:
            try:
                from fido2.hid import CtapHidDevice
                here["fido2"] = len(list(CtapHidDevice.list_devices())) == 1
            except Exception:
                here["fido2"] = None
    counts = {}
    out = []
    for slot in slots:
        counts[slot["kind"]] = counts.get(slot["kind"], 0) + 1
        out.append({"kind": slot["kind"], "needs_pin": slot["needs_pin"],
                    "unlockable_here": here.get(slot["kind"]) if check_here else None})
    return {"keyslots": out, "counts": counts}
