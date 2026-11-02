---
hide:
  - navigation
  - toc
---

# cryptoluggage { .cl-hide }

<div class="cl-hero">
::cl-logo::
</div>

=== "1. Create"

    Create the encrypted luggage file.

    ```cl-example
    @fresh
    $ cl create vault.lug
    ^ quit
    ```

=== "2. Add a secret"

    Add a user/password identity for a site (here, example.org), then show it.

    ```cl-example
    $ cl open vault.lug
    ^ secret set example.org
    ^ example.org
    ^ n
    ^ me@example.org
    ^ y
    ^ n
    ^ quit
    $ cl secret cat vault.lug example.org
    ```

=== "3. Add files"

    Store files and images in the luggage, too.

    ```cl-example
    ! echo "meeting notes" > notes.txt
    ! cp "$CL_DOCS_ASSETS/debian.png" debian.png
    $ cl open vault.lug
    ^ file import notes.txt /notes.txt
    ^ file import debian.png /img/debian.png
    ^ file ls
    ^ file cat /notes.txt
    ^~ file icat /img/debian.png | assets/debian.png
    ^ quit
    ```

=== "4. Unlock with the TPM"

    Bind a key to this machine's TPM, then open the luggage without typing a passphrase. Great for scripting via the CLI interface.

    ```cl-example
    @recorded tpm-demo
    ```

Encrypted vaults for secrets and files, in one portable `.lug` file.
{ .cl-tagline }

- **Secrets and files**: manage identities (e.g., site user/passwords) and secret files (documents, images, keys).
- **Flexible, well-defined access**: passphrase, printed recovery code, FIDO2 key, TPM. Any one unlocks.
- **Safe at rest**: stolen copies of every vault on your disks reveal nothing useful.
- **Future-ready**
    - Post-GPU and post-quantum algorithm choices (see the [security model](security/index.md)).
    - Based on well-tested `sqlite3` and `cryptography` libraries.
