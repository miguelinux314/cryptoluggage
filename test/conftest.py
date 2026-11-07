"""pytest hooks: reminders printed at the end of every regular run about tests that are
deliberately not part of it."""

import os

import isolated_env  # noqa: F401


def pytest_terminal_summary(terminalreporter):
    if not (os.geteuid() == 0 and os.environ.get("CRYPTOLUGGAGE_SUDO_TESTS") == "1"):
        terminalreporter.section("reminders", sep="-", yellow=True)
        terminalreporter.write_line(
            "NOT RUN: real daemon install/uninstall/status tests (root only). Run them "
            "yourself:\n  sudo CRYPTOLUGGAGE_SUDO_TESTS=1 $(command -v python3) -m pytest -v test/test_tpmd_sudo.py")
    if os.environ.get("CRYPTOLUGGAGE_HW_TESTS") != "1":
        terminalreporter.write_line(
            "NOT RUN: real-TPM tests. Run them as your normal user (in the cryptoluggage-tpm "
            "group):\n  CRYPTOLUGGAGE_HW_TESTS=1 python3 -m pytest -v test/test_tpm_hardware.py")
    terminalreporter.write_line(
        "FIDO2: these tests use the software authenticator; enrolment and unlock were also verified by hand "
        "with a real YubiKey on a real Luggage (2026-11-02).")
