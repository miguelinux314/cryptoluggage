---
hide:
  - toc
---

# User manual { .cl-hide }

::cl-logo-text::

<div class="cl-rows" markdown>

<details class="cl-row" open markdown>
<summary><span class="cl-ico cl-ico-vault"></span><span class="cl-row-text"><span class="cl-row-title">Store and retrieve</span><span class="cl-row-desc">Always encrypted at rest; decrypted only in memory, unless you extract it.</span></span></summary>

<div class="cl-lines" markdown>

[<span class="cl-ico cl-ico-create"></span><b>Create and open</b><span class="cl-desc">One file holds it all; see what it reveals without a passphrase.</span>](start.md){ .cl-line }

[<span class="cl-ico cl-ico-secrets"></span><b>Secrets</b><span class="cl-desc">Named text: store it, find it by name, show it on demand.</span>](secrets.md){ .cl-line }

[<span class="cl-ico cl-ico-files"></span><b>Files</b><span class="cl-desc">Documents and images in the same file, viewed without writing them out.</span>](files.md){ .cl-line }

[<span class="cl-ico cl-ico-export"></span><b>Passphrase and export</b><span class="cl-desc">Change the passphrase; take everything out in plain formats.</span>](own-your-data.md){ .cl-line }

[<span class="cl-ico cl-ico-wrench"></span><b>Maintenance</b><span class="cl-desc">Check a luggage, back it up, reclaim its space.</span>](maintenance.md){ .cl-line }

</div>

</details>

<details class="cl-row" markdown>
<summary><span class="cl-ico cl-ico-key"></span><span class="cl-row-text"><span class="cl-row-title">Keyslots</span><span class="cl-row-desc">Choose how a luggage opens, and how many ways in it has.</span></span></summary>

<div class="cl-lines" markdown>

[<span class="cl-ico cl-ico-doors"></span><b>Why keyslots</b><span class="cl-desc">Several ways in, any one opens it; how to list, add and remove them.</span>](keyslots.md){ .cl-line }

[<span class="cl-ico cl-ico-typing"></span><b>Passphrase</b><span class="cl-desc">Portable and recoverable; a second one, and removing one.</span>](passphrase.md){ .cl-line }

[<span class="cl-ico cl-ico-token"></span><b>Hardware key (FIDO2)</b><span class="cl-desc">A touch (and PIN) to prove you are there: one-time logins.</span>](fido2.md){ .cl-line }

[<span class="cl-ico cl-ico-chip"></span><b>TPM</b><span class="cl-desc">This machine, as booted: programs that start by themselves.</span>](tpm.md){ .cl-line }

</div>

</details>

<div class="cl-row cl-row-link" markdown>

[<span class="cl-ico cl-ico-pen"></span><span class="cl-row-text"><span class="cl-row-title">Signing</span><span class="cl-row-desc">Sign a file with a luggage's identity; anyone can verify it with only the luggage file.</span></span>](signing.md)

</div>

<details class="cl-row" markdown>
<summary><span class="cl-ico cl-ico-robot"></span><span class="cl-row-text"><span class="cl-row-title">For maintainers and agents</span><span class="cl-row-desc">Using cryptoluggage from other projects, and what our agents follow.</span></span></summary>

<div class="cl-lines" markdown>

[<span class="cl-ico cl-ico-robot"></span><b>Overview</b><span class="cl-desc">Which keyslot suits which job, and who decides about keys.</span>](agents/index.md){ .cl-line }

[<span class="cl-ico cl-ico-branch"></span><b>In other projects</b><span class="cl-desc">Library, services on the TPM, one-time logins on a key, tests.</span>](agents/projects.md){ .cl-line }

[<span class="cl-ico cl-ico-scroll"></span><b>Agent skill</b><span class="cl-desc">The rules and cheat sheet an agent can work from.</span>](agents/skill.md){ .cl-line }

</div>

</details>

<details class="cl-row" markdown>
<summary><span class="cl-ico cl-ico-window"></span><span class="cl-row-text"><span class="cl-row-title">Command line and web interface</span><span class="cl-row-desc">About the programs themselves: install, shell, help, ports and the background service.</span></span></summary>

<div class="cl-lines" markdown>

[<span class="cl-ico cl-ico-download"></span><b>Install</b><span class="cl-desc">pip, the optional system pieces, and starting the GUI.</span>](install.md){ .cl-line }

[<span class="cl-ico cl-ico-prompt"></span><b>Interactive shell</b><span class="cl-desc">The prompt of an open luggage; shortcuts and completion.</span>](shell.md){ .cl-line }

[<span class="cl-ico cl-ico-help"></span><b>Help and system info</b><span class="cl-desc">`cl help`, the info boxes and what they report.</span>](utilities.md){ .cl-line }

[<span class="cl-ico cl-ico-globe"></span><b>Web interface</b><span class="cl-desc">Port, set-up, unlocking, tray icon and the user service.</span>](gui.md){ .cl-line }

</div>

</details>

<div class="cl-row cl-row-link" markdown>

[<span class="cl-ico cl-ico-shield"></span><span class="cl-row-text"><span class="cl-row-title">Security model</span><span class="cl-row-desc">What is encrypted, what is not, and what holding the file lets an attacker do.</span></span>](../security/index.md)

</div>

</div>
