"""pytest hooks: reminders printed at the end of every regular run about tests that are
deliberately not part of it."""

import os

import isolated_env  # noqa: F401

import account_home_isolation


def _refused_accesses() -> str:
    """What the run (the processes it started included) was refused: accesses to the real per-user folder."""
    try:
        with open(os.environ.get(account_home_isolation.REFUSED_LOG_VARIABLE, "")) as handle:
            return handle.read()
    except OSError:
        return ""


def pytest_sessionfinish(session, exitstatus):
    if _refused_accesses():             # also when the code under test swallowed the error
        session.exitstatus = 1


def pytest_terminal_summary(terminalreporter):
    refused = _refused_accesses()
    if refused:
        terminalreporter.section("THE REAL PER-USER FOLDER WAS REACHED FOR (refused): the run FAILS", sep="!", red=True)
        terminalreporter.write_line(refused)
    if not (hasattr(os, "geteuid") and os.geteuid() == 0 and os.environ.get("CRYPTOLUGGAGE_SUDO_TESTS") == "1"):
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
