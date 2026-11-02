@tpm
@fresh
! printf 'example.org,"user: me@example.org\npass: s3cret"\n' > in.csv
! cl create vault.lug --exit-after-create
! cl secret import vault.lug in.csv
$ cl key add vault.lug --type tpm --mode machine
> MACHINE
$ cl secret cat vault.lug example.org
