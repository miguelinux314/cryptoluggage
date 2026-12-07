@tpm
@fresh
! cl create luggage.lug
! cl open luggage.lug
^ secret set example.org
^| user: me@example.org{enter}pass: correct-horse-1{enter}{ctrl+s}
^ quit
$ cl key add luggage.lug --tpm-os
> OS
$ cl secret cat luggage.lug example.org
