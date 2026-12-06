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

**Encrypted secrets and files in discrete and discreet `.lug` files.**

- **One (encrypted) file** per luggage, [command-line](https://miguelinux314.github.io/cryptoluggage/using/shell/) (`cl`) and [graphical](https://miguelinux314.github.io/cryptoluggage/using/gui/) (`cl gui`) clients.
- **Post-GPU and post-quantum** crypto choices: see the [security model](https://miguelinux314.github.io/cryptoluggage/security/).
- **Configurable key slots**: you choose [how to unlock](https://miguelinux314.github.io/cryptoluggage/using/keyslots/).
    - Passphrases.
    - FIDO2 hardware keys.
    - TPM bindings: session, OS, machine.
- **Developer and agent ready**: [embed in your projects](https://miguelinux314.github.io/cryptoluggage/using/agents/projects/) and workflows.

<p align="center">
  <a href="https://miguelinux314.github.io/cryptoluggage/#walkthrough"><b>Walkthrough</b></a> &nbsp;·&nbsp;
  <a href="https://miguelinux314.github.io/cryptoluggage/#anatomy"><b>Anatomy</b></a> &nbsp;·&nbsp;
  <a href="https://miguelinux314.github.io/cryptoluggage/using/"><b>User manual</b></a> &nbsp;·&nbsp;
  <a href="https://miguelinux314.github.io/cryptoluggage/security/"><b>Security model</b></a>
</p>

```bash
pip install cryptoluggage
cl create luggage.lug
```

## Documentation

**<https://miguelinux314.github.io/cryptoluggage/>**: quick start, usage, the security model with diagrams,
post-quantum analysis, command reference. Every example in the manual is run for real when it is built.

Source of the manual: [`doc/manual/`](doc/manual/), built with `make docs` (podman). Release history: [`CHANGELOG.md`](CHANGELOG.md).

## Licence

MIT, see [`LICENSE`](LICENSE).
