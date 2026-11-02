---
hide:
  - navigation
  - toc
---

# cryptoluggage { .cl-hide }

::cl-logo::

Encrypted vaults for secrets and files, in one portable `.lug` file.
{ .cl-tagline }

- **Secrets and files**: structured secrets, an encrypted file tree, one file to back up.
- **Many ways in**: passphrase, printed recovery code, FIDO2 key, TPM. Any one unlocks.
- **Safe at rest**: stolen copies of every vault on your disks reveal nothing useful.
- **Scriptable**: every command works one-shot, `cl secret cat vault.lug github`.

```bash
pip install cryptoluggage
```

```cl-example
@fresh
! printf 'github,"user: me\npass: hunter2"\n' > accounts.csv
$ cl create vault.lug --exit-after-create
$ cl secret import vault.lug accounts.csv
$ cl secret ls vault.lug
```

[Quick start](quickstart.md){ .md-button } [Security model](security/index.md){ .md-button }
