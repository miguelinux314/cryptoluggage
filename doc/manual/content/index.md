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

- **One (encrypted) file** per luggage, [CLI](#){ data-cl-mode=cli } and [GUI](#){ data-cl-mode=gui } clients.

- **Post-GPU and post-quantum** crypto choices: see the [security model](security/index.md).

- **Configurable key slots**: you choose [how to unlock](using/keyslots.md).
    - Passphrases.
    - FIDO2 hardware keys.
    - TPM bindings: session, OS, machine.

- **[Developer and agent ready](using/agents/index.md)**: [embed in your projects](using/agents/projects.md) and workflows.

<div class="cl-views" role="group" aria-label="What to show on the right" markdown>
[GUI](#gui){ data-cl-view=gui role=button }
[CLI](#cli){ data-cl-view=cli role=button }
[Walkthrough](#walkthrough){ data-cl-view=walk role=button }
[Anatomy](#anatomy){ data-cl-view=anatomy role=button }
</div>

</div>

<div class="cl-view cl-view-gui" markdown>
<figure class="cl-intro">
<img src="assets/gui/gui-hero-secret.png" alt="The GUI with a secret selected: its name, size and buttons" width="756" height="856">
</figure>
</div>

<div class="cl-view cl-view-anatomy" markdown>
::diagram anatomy::

Every part links to the page that explains it. [All of it, in detail](security/index.md).
</div>

::cl-switch::

=== "0. Install cl"

    Install using pip. Add support for TPM and FIDO2 chips via apt (or your package manager).

    <div class="cl-gui-only" markdown>
    Installing is done from the command line for now. The GUI is not a separate install: it is part of the same package.
    Start it with:

    ::gui-start::

    </div>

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

    <div class="cl-panes" markdown>

    <div class="cl-pane cl-pane-cli" markdown>

    ```cl-example
    @fresh
    @boxes
    @show-passphrase
    $ cl create luggage.lug
    ```

    </div>

    <div class="cl-pane cl-pane-gui" markdown>

    ::gui-shot gui-create-form.png::

    ::gui-shot gui-create-done.png::

    ::gui-shot gui-create-unlock.png::

    </div>

    </div>

=== "2. Keep secrets"

    [Store secrets](using/secrets.md#create-or-edit), such as a site's user and password, then [find](using/secrets.md#list) and [show](using/secrets.md#show) them on demand.

    <div class="cl-panes" markdown>

    <div class="cl-pane cl-pane-cli" markdown>

    ```cl-example
    $ cl open luggage.lug
    ^ secret set example.org
    ^| user: me@example.org{enter}pass: correct-horse-1{enter}{ctrl+s}
    ^ secret ls *.org
    ^ quit
    $ cl secret cat luggage.lug example.org
    ```

    </div>

    <div class="cl-pane cl-pane-gui" markdown>

    ::gui-shot gui-secret-edit.png::

    ::gui-shot gui-secret-show.png::

    </div>

    </div>

=== "3. Hide files"

    [Store files](using/files.md) (including documents and images) in the luggage, then [view and manage](using/files.md) them.

    <div class="cl-panes" markdown>

    <div class="cl-pane cl-pane-cli" markdown>

    ```cl-example
    ! echo "meeting notes" > notes.txt
    ! cp "$CL_DOCS_ASSETS/cryptoluggage.png" cryptoluggage.png
    $ cl open luggage.lug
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

    </div>

    <div class="cl-pane cl-pane-gui" markdown>

    ::gui-shot gui-files-import.png::

    ::gui-shot gui-files-display.png::

    ::gui-shot gui-files-delete.png::

    </div>

    </div>

=== "4. TPM unlock"

    [Bind](using/tpm.md#enrol) a key to this machine's [TPM](security/keyslots.md) (machine, OS and session). Open without a passphrase.

    <div class="cl-panes" markdown>

    <div class="cl-pane cl-pane-cli" markdown>

    ```cl-example
    @recorded tpm-demo
    ```

    </div>

    <div class="cl-pane cl-pane-gui" markdown>

    ::gui-shot gui-tpm-kinds.png::

    ::gui-shot gui-tpm-warning.png::

    ::gui-shot gui-tpm-added.png::

    ::gui-shot gui-tpm-reopen.png::

    ::gui-shot gui-tpm-opened.png::

    </div>

    </div>

=== "5. Hardware key"

    [Enrol a FIDO2 hardware key](using/fido2.md), then open the luggage with a touch and the key's PIN instead of a passphrase.

    <div class="cl-panes" markdown>

    <div class="cl-pane cl-pane-cli" markdown>

    ```cl-example
    @fido2
    $ cl key add luggage.lug --fido2-pin
    > TRUST
    $ cl secret cat luggage.lug example.org
    ```

    </div>

    <div class="cl-pane cl-pane-gui" markdown>

    ::gui-shot gui-fido-warning.png::

    ::gui-shot gui-fido-pin.png::

    ::gui-shot gui-fido-added.png::

    ::gui-shot gui-fido-unlock.png::

    ::gui-shot gui-fido-unlock-pin.png::

    </div>

    </div>

<div class="cl-view cl-view-cli" markdown>
```cl-example
@fresh
! cl create luggage.lug
! cl open luggage.lug
^ secret set example.org
^| user: me@example.org{enter}pass: correct-horse-1{enter}{ctrl+s}
^ quit
$ cl secret cat luggage.lug example.org
```
</div>
