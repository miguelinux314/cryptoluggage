---
hide:
  - navigation
  - toc
---

# cryptoluggage { .cl-hide }

<div class="cl-hero" markdown>
::cl-logo::

Encrypted secrets and files in discrete and discreet `.lug` files.
{ .cl-tagline }

- **Post-GPU and post-quantion** crypto choices: see [security model](security/index.md).

- **Configurable key slots**: you choose how to unlock.
    - Passphrases.
    - FIDO2 hardware keys.
    - TPM bindings: session, OS, machine.
    
- **CLI and GUI** interfaces.
</div>

=== "0. Install cl"

    Install using pip. Add support for TPM and FIDO2 chips via apt (or your package manager).

    ```cl-example
    @recorded pip-install
    @fake-tpm-install
    $ cl tpm install    # optional, only for the TPM keyslot: asks for sudo
    % cut ^--- install script | ^Type exactly => [... the root script it will run ...]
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
    ```

=== "2. Keep secrets"

    [Store secrets](using/secrets.md#create-or-edit), such as a site's user and password, then [find](using/secrets.md#list) and [show](using/secrets.md#show) them on demand.

    ```cl-example
    $ cl open vault.lug
    ^ secret set example.org
    ^| user: me@example.org{enter}pass: correct-horse-1{enter}{ctrl+s}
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

    [Enrol a FIDO2 hardware key](using/fido2.md), then open the luggage with a touch and the key's PIN instead of a passphrase.

    ```cl-example
    @fido2
    $ cl key add vault.lug --fido2-pin
    > TRUST
    $ cl secret cat vault.lug example.org
    ```
