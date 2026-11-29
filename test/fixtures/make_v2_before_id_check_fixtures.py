"""Writes the two v2_*_before_id_check.lug fixtures: format_version 2 Luggages made by the development code from BEFORE
opening started to check luggage_id against the master key, so that the check is proven not to refuse them.

Run with that older code first on the import path, from the repository root, e.g.:

    git archive 2a67cb8 cryptoluggage | tar -x -C <new empty directory>
    PYTHONPATH=<that directory> python3 test/fixtures/make_v2_before_id_check_fixtures.py <that directory>

The only TPM used is the repository's fake tpm2-tools. The passphrase is for these test files only."""
import os
import platform
import sys
import tempfile

older_tree = os.path.abspath(sys.argv[1])
fixtures = os.path.dirname(os.path.abspath(__file__))
scratch = tempfile.mkdtemp(prefix="cl-fixtures-")
os.environ.update({"CRYPTOLUGGAGE_ANCHOR_DIR": scratch, "CRYPTOLUGGAGE_RUNTIME_DIR": scratch,
                   "CRYPTOLUGGAGE_TPM_BACKEND": "direct",
                   "CRYPTOLUGGAGE_TPMD_TOOLDIR": os.path.join(fixtures, os.pardir, "fake_tpm2")})
platform.node = lambda: "fixture-host"        # recorded in the keyslot labels

import cryptoluggage
from cryptoluggage import Luggage
from cryptoluggage.luggage import LuggageParams
from cryptoluggage.tpm_keyslot import Tpm2Factor

assert os.path.abspath(cryptoluggage.__file__).startswith(older_tree + os.sep), cryptoluggage.__file__
LuggageParams.default_argon2_memory_cost_kib = 8 * 1024
LuggageParams.default_argon2_parallelism = 1
PASSPHRASE = "fixture-test-password-v2"

path = os.path.join(fixtures, "v2_passphrase_before_id_check.lug")
with Luggage.create_new(path, PASSPHRASE) as luggage:
    luggage.secrets["k"] = "v"

# Opened only by a TPM keyslot bound to PCRs alone: the one kind that does not depend on the stored ID.
path = os.path.join(fixtures, "v2_pcr_only_tpm_before_id_check.lug")
with Luggage.create_new(path, PASSPHRASE) as luggage:
    passphrase_slot = luggage.list_keyslots()[0]["slot_id"]
    luggage.enroll_keyslot(Tpm2Factor(bind="machine", require_auth=False))
with Luggage(path, passphrase=None, try_fido2=False) as luggage:
    luggage.revoke_keyslot(passphrase_slot)
    luggage.secrets["k"] = "v"
