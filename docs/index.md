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

    Store a text file and an image in the luggage, then list and display them.

    ```cl-example
    ! echo "meeting notes" > notes.txt
    ! cp "$CL_DOCS_ASSETS/debian.png" debian.png
    $ cl file import vault.lug notes.txt /notes.txt
    $ cl file import vault.lug debian.png /img/debian.png
    $ cl file ls vault.lug
    $ cl file cat vault.lug /notes.txt
    $~ cl file icat vault.lug /img/debian.png
    % image assets/debian.png
    ```

=== "4. Unlock with the TPM"

    Bind a key to this machine's TPM, then open the luggage without typing a passphrase.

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
