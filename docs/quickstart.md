# Quick start

Every example on this site is **run for real** when the manual is built; the output is not typed in.
The passphrase prompts are answered automatically and never shown.

## Create

```cl-example
@fresh
$ cl create vault.lug --exit-after-create
```

Without `--exit-after-create`, `cl create` drops you into the [interactive shell](using/shell.md).

## Put secrets in

A secret has a name, and one or more identities with typed fields.

```cl-example
! printf 'github,"user: me\npass: hunter2"\nbank,"iban: ES00 1234"\n' > accounts.csv
$ cl secret import vault.lug accounts.csv
$ cl secret ls vault.lug
$ cl secret cat vault.lug github
```

## Put files in

```cl-example
! echo "top secret" > plan.txt
$ cl file import vault.lug plan.txt /docs/plan.txt
$ cl file tree vault.lug
```

## Take them out

```cl-example
$ cl file extract vault.lug /docs/plan.txt back.txt
$ cat back.txt
```

## Look without opening

`cl info` needs **no passphrase**; it reads only what the file shows anyone.

```cl-example
$ cl info vault.lug --quiet
```

## Add a second way in

```cl-example
$ cl key add vault.lug --type password
$ cl key list vault.lug
```

!!! tip "Short forms"
    `cl key add pass` = `password`; `cl key rm` = `cl key remove`; ids can be shortened to any unique prefix of 4+ characters.
