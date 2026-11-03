---
hide:
  - navigation
  - toc
---

# cryptoluggage { .cl-hide }

<div class="cl-hero" markdown>
::cl-logo::

Encrypted vaults for secrets and files, in one portable `.lug` file.
{ .cl-tagline }

- **Secrets and files**: site identities, documents, images, keys.
- **Fully configurable key slots**: any one unlocks
    - Passphrase
    - FIDO2 hardware key
    - TPM
- **Safe at rest**: stolen copies of your vaults reveal nothing useful.
- **Future-ready**
    - Post-GPU and post-quantum algorithm choices ([security model](security/index.md)).
    - Built on `sqlite3`, `cryptography`, `python-fido2` and `tpm2-tools`.
</div>

=== "0. Install cl"

    Install using pip. Add support for TPM and FIDO2 chips via apt (or your package manager).

    ```cl-example
    @recorded pip-install
    @fake-tpm-install
    $ cl tpm install    # optional, only for the TPM keyslot: asks for sudo
    % cut ^This will install | ^Type exactly => [... lists what it will change and the root script it will run ...]
    > INSTALL
    $ cl info --quiet
    $ cl help
    ```

===+ "1. Create luggages"

    [Create](using/shell.md) the encrypted luggage file. It can be stored anywhere.

    ```cl-example
    @fresh
    @boxes
    @show-passphrase
    $ cl create vault.lug
    ^ quit
    ```

=== "2. Keep secrets"

    [Store secret identities](using/secrets.md#create-or-edit), such as a site's user and password, then [find](using/secrets.md#list) and [show](using/secrets.md#show) them on demand.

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

=== "3. Hide files"

    [Store files](using/files.md) (including documents and images) in the luggage, then [view and manage](using/files.md) them.

    ```cl-example
    ! echo "meeting notes" > notes.txt
    ! cp "$CL_DOCS_ASSETS/cryptoluggage.png" cryptoluggage.png
    $ cl open vault.lug
    ^ file import notes.txt /notes.txt
    ^ file import cryptoluggage.png /img/cryptoluggage.png
    ^ file ls
    ^ file cat /notes.txt
    ^~ file icat /img/cryptoluggage.png | assets/cryptoluggage.png
    ^ file rm /notes.txt
    ^ 1
    ^ file ls
    ^ quit
    ```

=== "4. TPM unlock"

    [Bind](using/tpm.md#enrol) a key to this machine's [TPM](security/keyslots.md) (machine, OS and session). Open without a passphrase.

    ```cl-example
    @recorded tpm-demo
    ```

=== "5. Hardware key"

    [Enrol](using/fido2.md) a FIDO2 security key, then open the luggage with a touch instead of a passphrase.

    ```cl-example
    @fido2
    $ cl key add vault.lug --fido2-nopin
    > TRUST
    $ cl secret cat vault.lug example.org
    ```
