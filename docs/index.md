---
hide:
  - navigation
  - toc
---

# cryptoluggage { .cl-hide }

::cl-logo::

Encrypted vaults for secrets and files, in one portable `.lug` file.
{ .cl-tagline }

=== "1. Create and store"

    ```cl-example
    @fresh
    $ cl create vault.lug
    ^ secret set example.org
    ^ personal
    ^ n
    ^ me@example.org
    ^
    ^
    ^ quit
    $ cl secret cat vault.lug example.org
    ```

=== "2. Add files"

    ```cl-example
    ! echo "meeting notes" > notes.txt
    ! cp "$CL_DOCS_ASSETS/lock.png" logo.png
    $ cl file import vault.lug notes.txt /notes.txt
    $ cl file import vault.lug logo.png /img/logo.png
    $ cl file ls vault.lug
    $ cl file cat vault.lug /notes.txt
    ```

    <div class="cl-term"><pre><code><span class="cl-cmd"><span class="cl-ps">$</span> cl file icat vault.lug /img/logo.png</span>
    Passphrase:
    <img class="cl-icat" src="assets/lock.png" alt="the stored image, rendered in the terminal"></code></pre></div>

    `file icat` draws the image in the terminal[^kitty].

=== "3. Unlock with the TPM"

    ```cl-example
    @recorded tpm-demo
    ```

[^kitty]: The image is rendered with kitty's graphics protocol, so it needs the kitty terminal.


- **Secrets and files**: manage identities (e.g., site user/passwords) and secret files (documents, images, keys).
- **Flexible, well-defined access**: passphrase, printed recovery code, FIDO2 key, TPM. Any one unlocks.
- **Safe at rest**: stolen copies of every vault on your disks reveal nothing useful.
- **Scriptable**: every command works one-shot, `cl secret cat vault.lug github`.
- **Future-ready**
    - Post-GPU and post-quantum algorithm choices (see the [security model](security/index.md)).
    - Based on well-tested `sqlite3` and `cryptography` libraries.
