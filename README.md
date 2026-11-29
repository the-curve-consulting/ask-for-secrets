# ask-for-secrets

A Claude Code skill, and the `asksecret` CLI behind it, for getting a secret from a human without the secret entering the conversation.

Claude runs `asksecret request`, shows you a link, and waits. You type the value into a form. It is encrypted in your browser to a key that exists only in the memory of a helper process on the machine that asked, written to a file with mode 0600, and from then on Claude uses it by name through `asksecret exec`, which redacts the value from command output.

## Install

As a Claude Code plugin (no Go needed):

```
/plugin install ask-for-secrets --marketplace the-curve-consulting/ask-for-secrets
```

On Claude Code older than 2.1.275, add the marketplace first: `/plugin marketplace add the-curve-consulting/ask-for-secrets`, then `/plugin install ask-for-secrets@ask-for-secrets`.

The plugin carries the skill and a small launcher, `scripts/asksecret`, which the skill uses when `asksecret` is not already on your PATH. The first time it runs, the launcher downloads the binary for your platform (Linux, macOS or Windows; x86-64 or ARM64) from this project's release of the same version, and refuses it unless its SHA-256 matches the one recorded in the plugin's `SHA256SUMS` file. It needs `curl`.

From source:

```bash
make install   # builds, copies asksecret to ~/.local/bin, links the skill into ~/.claude/skills
```

Needs Go 1.26 or newer (for `crypto/hpke`). The form needs a browser with X25519 in WebCrypto: Chrome 133+, Firefox 130+, Safari 17+.

## Use

```bash
asksecret request --env-file .env STRIPE_SECRET_KEY:"Stripe secret key"   # prints a URL, returns at once
asksecret wait <request id>                                               # blocks until answered
asksecret confirm <request id> <code>                                     # store it, given the code from your page
asksecret exec --env-file .env -- npm run migrate                         # inject + redact
asksecret list --env-file .env                                            # names only
```

`asksecret --help` lists everything. `skills/ask-for-secrets/SKILL.md` is what Claude reads.

### Giving a secret to a person

The other direction works too. When Claude creates an account, it can make the password without seeing it and hand it over through a link that opens once:

```bash
asksecret generate NEW_USER_PASSWORD
asksecret exec --name NEW_USER_PASSWORD -- sh -c 'create-user --name sam --password "$NEW_USER_PASSWORD"'
asksecret share --note "Staging admin account" --forget NEW_USER_PASSWORD:"Initial password"
```

`share` seals the value under a key that exists only in the link, leaves the sealed copy on the relay (or on a helper on your own machine, with no relay) and prints the link. The recipient's page fetches nothing until they press a button; then the relay hands the sealed copy over and erases it in the same step. A second visitor is told the link was already opened, and `asksecret wait ID` tells the sender when it was; the relay keeps that record for seven days after the link expires. `asksecret cancel ID` withdraws a link that has not been opened, and says so if it was opened first. The page tells the recipient nothing about the sending machine beyond the note you write. Links wait 24 hours by default and at most seven days.

## How it works

```
 asksecret request ──spawns──▶ helper process (detached)
                                 │ 1. generates X25519 keypair and fetch token (memory only); the 128-bit
                                 │    link secret is a hash of the public key and a random salt
                                 │ 2. derives the session id and a description key from the link secret
                                 │ 3. registers {id, sha256(token), encrypted description} with the relay
                                 │    and prints  https://relay/#<link secret>   (22 characters)
 you open the URL                │
   browser ── GET / ───────────▶ relay      (the #fragment is never sent)
   browser: derives id + key, fetches and decrypts the description (public key, salt, field names, note)
  browser: checks that the public key and salt hash to the link secret, or refuses
   browser: HPKE-seal answers to the public key, shows the confirmation code
   browser ── POST ciphertext ─▶ relay      (held in memory)
                                 │ 4. helper long-polls, fetches ciphertext with its token
                                 │ 5. decrypts, checks names, waits for the code, writes file 0600, acks
                                 ▼
 asksecret wait  ◀── status file (state only, never a value or the code)

 In step 5 the helper holds the decrypted value in memory until
 `asksecret confirm <id> <code>` supplies the code shown on your page.
```

- **Encryption**: HPKE (RFC 9180) base mode, DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM. A fresh keypair per request; the session id is bound in as HPKE `info`. Go's standard `crypto/hpke` on the receiving side, about 60 lines of WebCrypto in `internal/web/static/hpke.js` on the sending side, with an interop test between them.
- **Short links**: the link carries one 128-bit value, the first 16 bytes of SHA-256 over the helper's public key and a random salt. The session id and an AES-256-GCM key are derived from it with HKDF; the public key, salt, field names and note are stored on the relay encrypted under that key and bound to the session id. The relay never sees the fragment, so it can neither read that description nor swap the public key for its own. Because the link is a hash of the public key, somebody who knows the link cannot swap the key either: the page recomputes the hash and refuses a description that does not match.
- **The relay is blind**: it stores two opaque blobs per session in memory (the encrypted description and the encrypted answer) until the helper acknowledges or the TTL passes. It never receives a key, the field names, the note or the values in readable form, and the plaintext is padded to 256-byte blocks, so it learns the size of what was sent only to that granularity. It writes nothing to disk and has no access log.
- **Relay mode** uses a hosted relay so the link works from any device. This is the default whenever a relay is configured.
- **Local mode** runs the same relay code inside the helper on `127.0.0.1` with a strict Host check, so no third party is involved at all. This is the default when no relay is configured, and is available with `--mode local`.
- **Confirmation code** (both modes): after you submit, the page shows a six-digit code. It is exported from the HPKE encryption context (RFC 9180 section 5.3), so only your page and the helper can compute it; the relay and anyone who knows the link cannot. Nothing is written to disk until that code comes back through your chat to `asksecret confirm`. The code is not stored anywhere the AI can read, so only the person who submitted can supply it. Three wrong codes discard the value.

## What is and is not protected

| Threat | Outcome |
| --- | --- |
| Relay operator, its host, its logs, or anything on the network path reads traffic | Sees ciphertext only. |
| Someone obtains the URL (it appears in the AI transcript) | Cannot decrypt, and cannot make the page encrypt to a key of their own, because the link is a hash of the real public key. They could submit a value of their own before you do, but it is never stored: storing needs the confirmation code from the submitter's page, passed through your chat, and your own page tells you the link was already used. Junk submissions are rejected and the link stays usable. |
| Relay, or someone who knows the link, swaps the ciphertext for their own | The code you give Claude comes from the encryption context of the message your browser sent. A different message has a different code that the attacker cannot predict or steer, so it fails confirmation (one chance in a million per request) and is discarded. |
| Someone sends you a link they made themselves, on the genuine relay address | The page cannot tell who made a link. It says so prominently, and labels everything the requester wrote as the requester's own words. Only answer a request you started yourself, a moment ago. Operators who want to prevent this on their own hostname should restrict who can reach the relay. |
| Relay serves altered JavaScript that leaks what you type | The one real residual risk of any browser-delivered encryption. Mitigations: you run the relay yourself; before issuing a link the CLI downloads the relay's markup and scripts and warns if they differ from the copies compiled into the CLI; a strict CSP forbids inline script and third-party origins. A relay that serves good files to the CLI and bad ones to your browser would defeat this. Use local mode when you are at the machine. |
| A web page you visit attacks the local helper | Host header check defeats DNS rebinding; a submission needs the 128-bit session id; the only thing an attacker could do with it is submit their own value. |
| Another process running as you on the same machine | Out of scope. It can read your files anyway. |
| Another user on a shared machine, in local mode | Can see the link in the process list while the browser opens and could submit their own value, which fails confirmation as above; cannot decrypt yours. After the helper exits its port is free and another local user could serve a fake page on it, so never reopen a finished link. Prefer relay mode or `--no-open` on multi-user hosts. |
| Someone other than the recipient gets a share link (it appears in the AI transcript, and you may forward it) | Whoever opens it first reads the value: until then the link is as sensitive as the value itself. It opens once, so the intended recipient finds it already used and knows to have the value replaced, and the sender can see when it was opened. Nothing proves who opened it. Use it for values that can be replaced, such as an initial password that must be changed at first sign-in, and send the link over a channel only the recipient reads. |
| The relay is restarted while a share is waiting | The share is lost, because the relay keeps everything in memory. The link then says it has expired, and `asksecret wait` says why. Share again. |
| The AI prints the secret after it is stored | `asksecret exec` redacts exact values of six characters or more, their whitespace-trimmed form, and each line of a multi-line value. Encoded or otherwise transformed copies are not caught, so the skill also instructs Claude never to read or echo them. |

## Deploying the relay

One container, no state. See `Dockerfile`.

- **Run exactly one instance.** Sessions live in process memory, so there must be no horizontal scaling, and no scale-to-zero while a request is open (a restart just expires open requests; nothing else is lost).
- **HTTPS is required.** The CLI refuses a non-HTTPS relay, and WebCrypto needs a secure context. TLS can terminate at the platform's proxy.
- **Give it its own hostname** (for example `secrets.example.com`), not a path on a shared site, so the CSP and origin isolation mean something.
- **Requests can be held open for 25 seconds** (long-poll), so any proxy idle timeout must be at least 60 seconds.
- **Do not log request paths or bodies at the proxy** if you can avoid it. Paths contain session ids, which are not secret-bearing but are nobody's business.
- **Do not let a CDN or proxy rewrite responses** (minification, injected analytics, email obfuscation). The CLI compares the page's markup and scripts byte for byte with its own copies and warns the user on every request if anything differs.
- **Your own look**: put any of `brand.css`, `logo.svg`, `logo-dark.svg` and `favicon.svg` in a directory and start the relay with `-brand DIR` (or `BRAND_DIR`). `brand.css` is loaded after the default stylesheet; set the colour variables defined at the top of `internal/web/static/style.css`. These four files are not part of the CLI's check. Leave the warning on the form visible.

| Setting | Default | Meaning |
| --- | --- | --- |
| `PORT` / `ADDR` | `8080` | Listen port or full address. |
| `TRUST_PROXY` | `1` in the image | Take the client IP for rate limiting from the last `X-Forwarded-For` hop. Set to `0` if exposed directly. Assumes exactly one proxy in front; with two, every client shares one bucket. |
| `-per-ip-per-minute` | `30` | Requests and shares created, plus submissions and share openings, per client IP. |
| `-max-sessions` | `10000` | Requests and shares held at once. |
| `-max-per-ip` | `20` | Requests and shares held at once per client IP (per /64 for IPv6). |

| `-max-share-ttl` | `168h` | Longest a one-time share may wait to be opened. Lower it to limit how long anonymous data can sit on your relay. |
| `-max-memory-mb` | `32` | Total size of ciphertext held at once. New requests and submissions get 503 beyond it. |

Health check: `GET /healthz` returns `ok`. Resource needs are small: the ciphertext budget plus about 30 MB of memory, and a fraction of a CPU.

A public relay is an anonymous mailbox: anyone can create a session and park up to 72 KiB of opaque data in it for up to 30 minutes, or leave a share of up to 64 KiB for up to seven days (shares may take at most half of the session slots and half of the memory budget, so they cannot crowd out requests), and anyone can make a link to your hostname. Responses are never rendered or executed by a browser, but think about that before you expose one to the internet. The proxy in front must append the client address to `X-Forwarded-For` (or add its own header line); a value that is not an address is ignored.

Then point the CLI at it:

```bash
asksecret relay set https://secrets.example.com
```

The CLI and the relay should be built from the same version. When their pages differ the CLI says so and carries on; versions that speak different protocols will not work together, and the form then reports an error. Redeploy the relay when you release.

## Development

```bash
make test                                   # unit tests + Go/JS HPKE interop (uses node if present)
node test/browser.mjs "<url>" "<value>"     # drive the real page in headless Chromium
```
