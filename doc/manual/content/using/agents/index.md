# For maintainers and agents

cryptoluggage is meant to be used by people at a terminal or in the browser, and also by **programs**: scripts,
long-running services, test suites and AI coding agents. This part is the overview for those cases. It describes how we
use it ourselves in our projects, in general terms, and it publishes the description our agents follow.

!!! note "Programs use the keys; people decide about them"
    Anything that opens a luggage can read it, and **an open luggage allows key changes without asking for the
    passphrase again** (see the [security model](../../security/index.md)). So the working rule everywhere below is: a
    program opens a luggage only for what it was asked to do, and **adding, removing or changing keys is a human's
    decision**.

## Where each way in fits

| Situation | Keyslot | Why |
|---|---|---|
| A **service or timer** that starts without anyone present: a daemon, a backup job, a CI runner on one machine | [TPM](../tpm.md) | opens unattended, on that machine only, and stops opening if the machine's boot state changes |
| A **one-time or interactive login**: an operator starts something, proves they are there, and is done | [FIDO2 key](../fido2.md) | a touch (and a PIN) is needed every time; nothing is stored on the machine |
| A luggage you carry between machines, share, or must always be able to recover | [Passphrase](../passphrase.md) | needs nothing but the person who knows it |
| A **throw-away luggage** for tests and development | a random passphrase made in the program | nothing personal in it, so it can be recreated at will |

Most luggages have a passphrase *and* one more keyslot: the passphrase is the way back in when the other is lost.

## In this part

| | |
|---|---|
| [In other projects](projects.md) | the patterns: library, command line, services and logins, with code |
| [Agent skill](skill.md) | the rules and cheat sheet our agents work from, in plain language |

## What this part is not

It is not a place for anyone's data, paths, host names or project details: those stay in the projects. The examples use
made-up names. Where a step needs a human (installing the TPM service, enrolling a key, typing a confirmation), the pages
say so, and a program should stop and ask.
