---
hide:
  - navigation
  - toc
---

# cryptoluggage { .cl-hide }

::cl-logo::

Encrypted vaults for secrets and files, in one portable `.lug` file.
{ .cl-tagline }

<div class="cl-cards" markdown>
<div markdown>
**Secrets and files**<br>
Structured secrets, an encrypted file tree, one file to back up.
</div>
<div markdown>
**Many ways in**<br>
Passphrase, printed recovery code, FIDO2 key, TPM. Any one unlocks.
</div>
<div markdown>
**Safe at rest**<br>
Stolen copies of every vault on your disks reveal nothing useful.
</div>
<div markdown>
**Scriptable**<br>
Every command works one-shot: `cl secret cat vault.lug github`.
</div>
</div>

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
