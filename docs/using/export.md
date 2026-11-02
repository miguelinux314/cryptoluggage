# Export and import

!!! warning "Exports are plaintext"
    CSV and extracted files leave the encryption. They are written `0600` and never overwrite an existing file
    without `--force`, but deleting them is on you.

## Secrets as CSV

Format 2 writes one row per (secret, identity), with a header:

```text
secret_name,type_or_site,identity_index,fields_json,attachments_json
```

`attachments_json` lists attached files (`name`, `type`, `file`); their **content** is never in the CSV. If any secret
has attachments, give `--attachments-dir DIR` (`/dev/null` discards the content but keeps the names). A plain,
headerless two-column CSV (the format-1 shape) is still read as it always was.

```cl-example
@fresh
! printf 'github,"user: me\npass: hunter2"\n' > accounts.csv
! cl create vault.lug --exit-after-create
! cl secret import vault.lug accounts.csv
$ cl secret export vault.lug backup.csv
$ cat backup.csv
```

Import is `cl secret import vault.lug file.csv` (`--replace` overwrites same-named secrets). Rows with fewer than two
columns are skipped with a warning naming the row.

## Everything as files

```cl-example
@fresh
! echo one > a.txt
! cl create vault.lug --exit-after-create
! cl file import vault.lug a.txt /a.txt
$ cl file extract vault.lug / dump
$ ls dump
```
