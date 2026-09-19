"""cryptoluggage-tpmd: the TPM access-broker daemon (ROADMAP.md Workstream E).

This subpackage is stdlib-only (no cryptoluggage runtime dependency needed to import it) so
that cryptoluggage.tpm_keyslot can import cryptoluggage.tpmd.protocol client-side without
pulling in anything server-only. server.py/units.py are only exercised by the tpm-install/
tpm-status/tpm-uninstall CLI commands and by tests - never imported on an ordinary `cl open`.
"""
