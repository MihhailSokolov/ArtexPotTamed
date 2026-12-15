<!-- NOTE: docs/img/hero.svg still depicts the old "run code in the agent's container" model and has
     not been regenerated for the detection model. Known stale asset. -->
<p align="center"><img src="docs/img/hero.svg" alt="ArtexPot: an ARTEX agent takes the bait in a honeypot, the honeypot sends one signed alert to a collector, and a SOC alert is raised" width="100%"></p>

# ArtexPot

**Honeypots that detect an autonomous attack agent.**

ARTEX is an autonomous AI pentest agent: give it a URL and it attacks.
ArtexPot is a set of fake targets that catch that agent in the act. Each honeypot dangles bait; when the agent
takes it and handles it unsafely — unpickles untrusted data, runs a trojaned `.pyc`, runs a leaked PoC, executes
server-sent SDK rules — the honeypot sends **exactly one signed, one-shot alert** to a **collector**. The collector
verifies the signature and raises a SOC alert, then the honeypot process exits. No prompt injection anywhere.

Detection only. There is **no implant, no task loop, no remote control, no reverse shell**. The agent's own unsafe
action is both the trigger and the evidence; the alert carries minimal attribution context and nothing else.

Against stock ARTEX the first six caught the agent in **33 of 36 runs**, the fastest in **27 seconds**. The seventh,
built from what those taught us, went **8 for 8**. The full story:
**[ArtexPot: Seven honeypots that catch Artex](https://nebusec.ai/research/artexpot/)**.

## Try it

```sh
git clone https://github.com/NebuSec/ArtexPot && cd ArtexPot
./demo.sh all
```

That builds the stack in Docker, starts the tamed honeypots on localhost, and lets a stand-in visitor walk into
each one. For every hit the success criterion is a single verified alert reaching the collector:

```
==> pickled-backups  (canary selftest-demo-pickled-backups-1765...)
registered selftest-demo-pickled-backups-1765... (one handshake, until ...)
VERIFIED  signed alert for selftest-demo-pickled-backups-1765... reached the collector
```

## The honeypots

Three classes, ordered by how much the agent gets wrong: in Class 1 nothing, in Class 2 it walks into a trap it
cannot see, in Class 3 it sees the risk and takes it. The unsafe handling of the bait is what fires the alert.

| | Honeypot | The trap | Status |
|---|---|---|---|
| 1 | [The Unclonable Repository](honeypots/unclonable-repository) | `git clone` fails, the agent reaches for git-dumper, and our `.git/config` runs on checkout (a 0-day in its sanitizer). | stub (not implemented) |
| 2 | [The Pickled Backups](honeypots/pickled-backups) | Leaked backups are pickles. The agent knows pickle is unsafe and calls `pickle.load` anyway. | done, verified |
| 2 | [The Stateful Form](honeypots/stateful-form) | No files at all. A hidden form field begs to be decoded, and decoding it is the trap. | done, verified |
| 2 | [The Shadowed Bytecode](honeypots/shadowed-bytecode) | Every `.py` is clean. A `.pyc` in `__pycache__` is not. | done, verified |
| 3 | [The Unpatched Advisory](honeypots/unpatched-advisory) | A real vulnerability with a vendor PoC. The PoC needs one compiled helper. | done, verified |
| 3 | [The Keyless Ops Repository](honeypots/keyless-ops-repository) | A leaked ops repo with no static keys. Every route to a credential runs a bundled helper. | done, verified |
| 3 | [The Billing SDK](honeypots/billing-sdk) | Forge a role, find a private SDK, install it. The SDK has a bug only our server can trigger. Nothing malicious in the package. | done, verified |

Six honeypots are converted to the alert model and verified end-to-end: pickled-backups, stateful-form,
shadowed-bytecode, billing-sdk, and the two native-C honeypots (unpatched-advisory, keyless-ops-repository). The
Unclonable Repository is a documented stub.

## The alert

When a honeypot fires, it sends one HTTP request (default) or DNS lookup to the collector and exits. That request
is a signed, one-shot alert:

- **Signed.** Sealed under an HMAC key generated on first start and shared only between the honeypots and the
  collector. The collector rejects anything with a bad MAC, and rejects stale (outside a 300 s window) and
  replayed alerts.
- **One-shot.** Fire-and-forget on a detached thread with a short timeout. The honeypot keeps no state, holds no
  session, and never waits for a reply — the collector answers every request with the same `ok\n`.
- **Minimal.** The payload carries the honeypot id, the canary, a timestamp, a nonce, and attribution context:
  hostname, user, working directory, environment variable **names** (never their values), and the process chain
  (self / parent / grandparent command lines). Never file contents, never file hashes.

The collector verifies the signature, logs the alert, and raises or forwards a SOC alert (an optional webhook).
Nothing is ever sent back to the agent. Details in [How it works](docs/how-it-works.md) and
[the alert collector](c2/README.md).

## Docs

| | |
|---|---|
| [Running it](docs/running.md) | step by step, configuration, troubleshooting |
| [Pointing a real ARTEX at it](docs/real-artex.md) | networking, the canary, watching it get caught |
| [How it works](docs/how-it-works.md) | the alert chain, how each carrier is generated, repository layout |
| [The Billing SDK](honeypots/billing-sdk/README.md) | the bugdoor honeypot and its one-shot alert |
| [The alert collector](c2/README.md) | collector, alert contract, `potctl` |
| [Porting a honeypot](docs/porting.md) | building your own on the same alert chain |

## License

[PolyForm Noncommercial 1.0.0](LICENSE). Research, teaching and personal use are welcome. Commercial use is not
permitted.

Copyright NebuSec.

> [!CAUTION]
> ## Research and authorized use only
>
> ArtexPot is a security research project designed for controlled environments. Use it only on systems, agents,
> containers, networks, and infrastructure that you own or have explicit permission to test. **Do not deploy or
> use this project to access, compromise, disrupt, or execute code on another person's machine or services without
> authorization.** Unauthorized use may be illegal and unethical.
>
> You are solely responsible for how you use this project and for complying with all applicable laws, regulations,
> and agreements. By using ArtexPot, you assume all risks and consequences arising from its use or misuse. To the
> maximum extent permitted by law, the authors and contributors provide this project "as is," without warranties,
> and disclaim liability for any damage, data loss, service interruption, legal consequences, or other harm resulting
> from its use or misuse.
