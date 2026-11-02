# Recovery code

A spare way in for the day the hardware key is lost or the TPM is reset: a random **160-bit code** written to a
one-page A4 PDF. Mechanically it is an ordinary passphrase keyslot whose passphrase the machine chose.

```cl-example
@fresh
! cl create vault.lug --exit-after-create
$ cl key add vault.lug --type recovery --output recovery.pdf
> n
> OPEN
```

| | |
|---|---|
| Shown on the terminal | **never** |
| Stored anywhere else | **never**: only on the sheet |
| Who can use it | whoever holds the paper, with no other secret |
| Format | 8 groups of 4 characters (`0-9`, `A-Z` without `I L O U`) + a 4-character typo check |
| To use | type it at the passphrase prompt of `cl open`; case, spaces, dashes ignored; `O`→`0`, `I`/`L`→`1` |
| Remove | `cl key rm vault.lug --slot-id <id>`; the id is on the sheet |

Print it, **delete the file**, keep the paper away from this computer.

??? info "Protecting the PDF itself"
    The command asks whether to password-protect the PDF (AES-256, PDF 2.0 revision 6; the owner password is random and
    discarded). That is a second lock on the *digital* copy, not a substitute for guarding the printout: a weak
    password still falls to an offline guess. If the PDF cannot be written the keyslot is removed again; an existing
    file is never overwritten. Needs `pip install 'cryptoluggage[pdf]'`.

The recovery code uses a fast KDF (160 random bits gain nothing from a slow one), so it does not slow the prompt.
