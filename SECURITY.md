# Security

## Reporting a problem

Please report vulnerabilities privately, through GitHub's "Report a vulnerability" button on this repository (Security tab), not in a public issue. Say what an attacker can do and how; a proof of concept helps.

## What this project promises

The threat table in the [README](README.md#what-is-and-is-not-protected) is the statement of what is and is not protected. In short:

- A relay, its operator and the network see only encrypted data.
- Somebody who obtains a request link cannot read the answer, cannot make the page encrypt to a key of their own, and cannot get a value of their own stored.
- The secret is not printed by the tool, and `asksecret exec` redacts exact copies of it from command output.

## Known limits

- **A relay that serves altered JavaScript can read what you type.** This is true of every browser-delivered encryption scheme. The CLI compares the relay's files with its own and warns when they differ, which catches version drift and rewriting proxies, not a relay that sets out to deceive. Use a relay you run or trust, or local mode.
- **The AI agent runs as you.** Nothing technically stops a process with your permissions from reading a stored file. The tool never prints values and the skill instructs the agent not to; that is policy, not enforcement.
- **Redaction is exact-match.** Encoded or transformed copies of a value (base64, URL encoding, a substring) are not caught, and values under six characters are not redacted at all.
- **Anyone can create a link on an open relay.** The form warns about this; only answer a request you started.
- **A share link is a bearer link.** `asksecret share` protects the value from the relay and from the transcript once it has been opened, not from someone who gets the link first. Opening is one-time and visible to the sender, which makes interception detectable, not impossible.
- **No independent audit.** The design was reviewed adversarially before release, but not by an outside party. The HPKE sender in `internal/web/static/hpke.js` is hand-written on WebCrypto and tested for interoperability against Go's `crypto/hpke`.
