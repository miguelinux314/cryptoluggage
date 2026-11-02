@tpm
@fresh
! cl create vault.lug --exit-after-create
! cl open vault.lug
^ secret set example.org
^ example.org
^ n
^ me@example.org
^ y
^ n
^ quit
$ cl key add vault.lug --type tpm --mode machine
> MACHINE
$ cl secret cat vault.lug example.org
