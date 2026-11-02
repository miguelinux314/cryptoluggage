---
hide:
  - navigation
  - toc
---

# cryptoluggage { .cl-hide }

<div class="cl-hero">
::cl-logo::
</div>

=== "0. Install"

    Install the command-line tool with pip (from PyPI), then check it runs.

    ```cl-example
    @recorded pip-install
    $ cl --help
    ```

===+ "1. Create luggage"

    Create the encrypted luggage file. It can be stored anywhere.

    ```cl-example
    @fresh
    @boxes
    @show-passphrase
    $ cl create vault.lug
    ^ quit
    ```

=== "2. Add and find secrets"

    Store identities, such as a site's user and password, as structured secrets, and show them on demand.

    ```cl-example
    $ cl open vault.lug
    ^ secret set example.org
    ^ example.org
    ^ n
    ^ me@example.org
    ^ y
    ^ n
    ^ secret ls *.org
    ^ quit
    $ cl secret cat vault.lug example.org
    ```

=== "3. Add and remove files"

    Store files and images in the luggage.

    ```cl-example
    ! echo "meeting notes" > notes.txt
    ! cp "$CL_DOCS_ASSETS/debian.png" debian.png
    $ cl open vault.lug
    ^ file import notes.txt /notes.txt
    ^ file import debian.png /img/debian.png
    ^ file ls
    ^ file cat /notes.txt
    ^~ file icat /img/debian.png | assets/debian.png
    ^ file rm /notes.txt
    ^ 1
    ^ file ls
    ^ quit
    ```

=== "4. TPM unlock"

    Bind a key to this machine's TPM, then open the luggage without typing a passphrase. Great for scripting via the CLI interface.

    ```cl-example
    @recorded tpm-demo
    ```

=== "5. Hardware key"

    Enrol a FIDO2 security key, then open the luggage with a touch instead of a passphrase.

    ```cl-example
    @fido2
    $ cl key add vault.lug --type fido
    > TRUST
    $ cl secret cat vault.lug example.org
    ```

Encrypted vaults for secrets and files, in one portable `.lug` file.
{ .cl-tagline }

- **Secrets and files**: manage identities (e.g., site user/passwords) and secret files (documents, images, keys).
- **Flexible, well-defined access**: passphrase, printed recovery code, FIDO2 key, TPM. Any one unlocks.
- **Safe at rest**: stolen copies of every vault on your disks reveal nothing useful.
- **Future-ready**
    - Post-GPU and post-quantum algorithm choices (see the [security model](security/index.md)).
    - Based on well-tested `sqlite3` and `cryptography` libraries.
