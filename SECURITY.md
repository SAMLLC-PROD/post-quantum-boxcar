# Security policy

Post-Quantum Boxcar is a **preview** (1.0.0-rc1): not externally audited and not for production yet.
We still want every security report, and we treat them as private until a fix is out.

## Reporting a vulnerability

**Do not open a public issue, discussion or pull request for a vulnerability.**

Use GitHub's private vulnerability reporting: go to this repository's **Security** tab and choose
**Report a vulnerability**. Only the maintainers see the report.

If a report lands in a public issue, pull request or comment anyway, our triage bot moves it into a
private draft advisory, credits the reporter and hides the public text: see [BOT.md](BOT.md).

Please include:

- the version or commit, and how you run it (image, compose, systemd; the profile in use);
- what an attacker can do, and the steps or a proof of concept to reproduce it;
- any log lines, with secrets removed (Boxcar's own logs are designed to hold none).

What to expect:

- an acknowledgement within 5 working days;
- an assessment and, for a confirmed issue, a plan and a target date;
- a fix, a GitHub security advisory, and credit to you if you want it. Please give us a reasonable time
  to fix before you publish; we will agree a date with you.

## In scope

Anything that breaks what the project says it does, for example: a handshake that completes without the
configured post-quantum group, profile or pin; a byte relayed before peer verification; a downgrade; a
secret, path, host or key in any log line, error, `--check` output or admin endpoint; a fail-open path;
a crash or resource exhaustion a remote peer can trigger; a flaw in the release signing or verification
scripts.

Out of scope: weaknesses in OpenSSL or Python themselves (report those upstream; tell us too if Boxcar
should respond), the plaintext hop between Boxcar and the app (by design; keep it on localhost), and the
throwaway demo PKI.

## Supported versions

| version | supported |
|---|---|
| 1.0.0-rc1 (preview, `main`) | yes: fixes land on `main` |
| 0.1.0 | no (never published) |

The threat model and what is and is not logged are in
[docs/operator/SECURITY.md](docs/operator/SECURITY.md); known limits are in
[docs/operator/LIMITS.md](docs/operator/LIMITS.md).
