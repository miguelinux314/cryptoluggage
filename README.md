```text
  ┌┬──┐ ┌┬──┐ ┌┐ ┌┐ ┌┬──┐ ┌─┬┬─┐ ┌┬──┐
  ├┤    ├┼─┬┘ └┴─┼┤ ├┼──┘   ├┤   ├┤  │
  └┴──┘ └┘ └  └──┴┘ └┘      └┘   └┴──┘
┌┐    ┌┐  ┐ ┌┬──  ┌┬──  ┌┬──┐ ┌┬──  ┌┬──┐
├┤    ├┤  │ ├┤ ┬┐ ├┤ ┬┐ ├┼──┤ ├┤ ┬┐ ├┼─
└┴──┘ └┴──┘ └┴─┴┘ └┴─┴┘ └┘  ┘ └┴─┴┘ └┴──┘

               ;▄▄▄▄▄▄▄
           ,▄#▀└-     └*▀▄⌂
          ▄█└:,═^`  `"─,.,▀█,
         █▀╓≥^          `╦r╙█∩
        ▐█ ▓⌂             ╫w║█
        █▌▐▌              ▐▌▐█`
        █L▐▌              ▐▌ █⌐
        █L║▌              ▐▌ █⌐
        █Γ║▌              ▐▌ █⌐
     ]░╣ßM╣▓M╬╬╬╬å╫╣╣╬╬╬R╬▓╣╣╣▓Ω╬
     Ü░▓MU╜%│^└└]░Γ╘Ö░░░u≥╙▀┬▀▓h╫
     ]░▓░÷]╟¿»╔╦╚H░╦╪H╦┌┴╓,░*q▓U╫
     ]j▓my]⌂A╝░⌂r'''.j²"]╩!näí▓Uj
     ]j▓M░╠░┬╫░░░∞``.┘»!9¼%Hr]▓U]
     ]░▓U\╓∞─╫░*░░,."t^ïS┴░░╘]▓░]
     ]░▓╚╪╙░y╫░ - `"░≡r*╨⌂²Duì▓░r
     ] ║M░░:)r``╔,»,┐H~ `,`H']⌡-|
       ╟M*"^»═«░]*ⁿh╘U^*º«,⌐|"╬░:
     r]╢wµµ╔≤≥rrµwµΩ╔╔mæ≤≤╗≥≥w╬░╔
     ª╨≡╨dσh*τ*j▓ÑDD╬█M*h*hdd╨╨K╩
```

**Encrypted vaults for secrets and files, in one portable `.lug` file.**

- Structured secrets and an encrypted file tree, one file to back up.
- Several independent ways in: passphrase, FIDO2 key, TPM. Any one unlocks.
- An open vault allows key changes without re-authentication (add, remove, change the passphrase): do not leave one unattended.
- Safe at rest: someone holding every copy of your vaults gets nothing of value, now or against a quantum computer.
- Scriptable: every command also works one-shot, `cl secret cat vault.lug github`.

```bash
pip install cryptoluggage
cl create vault.lug
```

## Documentation

**<https://miguelinux314.github.io/cryptoluggage/>**: quick start, usage, the security model with diagrams,
post-quantum analysis, command reference. Every example in the manual is run for real when it is built.

Source of the manual: [`doc/manual/`](doc/manual/), built with `make docs` (podman). Release history: [`CHANGELOG.md`](CHANGELOG.md).

## Licence

MIT, see [`LICENSE`](LICENSE).
