# Command examples

One copy-pasteable example per command, using the sample names below (`vault.lug`, `github`, `/img/logo.png`...).
They used to be printed as the `Example` row of each command's `-h` card; the cards are now shorter and the examples live here.
Inside the interactive prompt the same commands drop `cl`, the group and the luggage path (`icat /img/logo.png 40`).

## Top-level shortcuts

```console
$ cl open vault.lug
$ cl create vault.lug
$ cl info
$ cl gui notes.lug
```

## Luggage files

```console
$ cl luggage create vault.lug
$ cl luggage open vault.lug
$ cl luggage info
$ cl luggage upgrade vault.lug
$ cl luggage compact vault.lug --lazy
$ cl luggage check vault.lug
$ cl luggage backup vault.lug backup.lug --force
```

## Keyslots

```console
$ cl key list vault.lug --identify
$ cl key add vault.lug --password
$ cl key remove vault.lug --slot-id a1b2c3
$ cl key pass vault.lug
```

## Secrets

```console
$ cl secret ls vault.lug --filter git
$ cl secret cat vault.lug github
$ cl secret set vault.lug github
$ cl secret rm vault.lug github
$ cl secret mv vault.lug github gitlab
$ cl secret qr vault.lug github --prefix pass:
$ cl secret export vault.lug secrets.csv --force
$ cl secret import vault.lug secrets.csv --replace
$ cl secret info vault.lug
```

## Files

```console
$ cl file ls vault.lug --filter git
$ cl file tree vault.lug --filter git
$ cl file cat vault.lug /img/logo.png
$ cl file icat vault.lug /img/logo.png --width 40
$ cl file import vault.lug ./logo.png /img/logo.png
$ cl file extract vault.lug /img/logo.png ./logo.png --force
$ cl file mv vault.lug /docs/a.txt /archive
$ cl file rm vault.lug /img/logo.png
$ cl file info vault.lug
```

## Signing

```console
$ cl verify ./note.txt ./note.txt.sig --luggage-path vault.lug
```

## TPM broker

```console
$ cl tpm install
$ cl tpm uninstall
$ cl tpm info
```
