@tpm
@fresh
! cl create luggage.lug
! cl open luggage.lug
^ secret set example.org
^| user: me@example.org{enter}pass: hE46yRD750MYusKAlpLIOXR7Wb5EJQMKZkpS1ePeWD482VSTc5m-3AQLDka2UecO{enter}{ctrl+s}
^ quit
$ cl key add luggage.lug --tpm-os
> OS
$ cl secret cat luggage.lug example.org
