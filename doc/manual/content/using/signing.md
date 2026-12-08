# Signing

`cl sign` authenticates the **contents of a file** with the Luggage's **ML-DSA-87** identity (FIPS 204,
post-quantum). The Luggage's `luggage_id` *is* the public key, so verifying needs **no passphrase**, only the `.lug`
file; producing a signature needs the luggage to be unlocked.

::cl-switch::

<div class="cl-panes" markdown>

<div class="cl-pane cl-pane-gui" markdown>

In the **Signatures** tab choose **Sign**, pick the file and press **Sign**; the signature is written next to it
(`<file>.cls` unless you name another). **Verify** takes the file and its signature and says whether they match this
luggage's identity.

::gui-shot gui-sign-form.png::

::gui-shot gui-sign-done.png::

::gui-shot gui-verify-done.png::

</div>

<div class="cl-pane cl-pane-cli" markdown>

## sign

`cl sign <luggage> <file> <signature>` writes the record (JSON) to the signature file and refuses to overwrite an
existing one unless `--force`. The signature is stateless: the Luggage remembers nothing about what it signed.

```cl-example
@fresh
! echo "release notes" > report.txt
! cl create vault.lug
$ cl sign vault.lug report.txt record.json
$ head -c 300 record.json
```

```cl-example
$ cl sign -h
```

## verify

`cl verify <luggage> <file> <signature>` checks the signature against the public identity key stored in the luggage.
It needs no passphrase. It exits `0` for valid and `1` for invalid.

```cl-example
$ cl verify vault.lug report.txt record.json
```

```cl-example
$ cl verify -h
```

</div>

</div>
