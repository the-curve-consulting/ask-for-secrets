---
name: ask-for-secrets
description: Get a secret from the user (API key, token, password, private key, connection string, any credential) without it ever entering the conversation. Use whenever a task needs a secret value you do not have, when the user offers to give you a credential, or before asking the user to paste one into chat. Runs the `asksecret` CLI, which gives the user a link to a form, receives the value end-to-end encrypted, stores it in a file, and lets you run commands with it injected and redacted. Also use to hand a secret to a person without it entering the conversation, for example the first password of an account you created: `asksecret generate` makes a password you never see and `asksecret share` gives a link that opens once.
---

# Ask for secrets

`asksecret` collects secrets from the user through a browser form and stores them on disk. The value is encrypted in the user's browser to a one-off key held only by a local helper process, so it never appears in this conversation, in command output, or on any server.

Your job is to keep it that way: you handle the secret by name and by file path, never by value.

## Running it

The commands below are written as `asksecret`. Check once with `command -v asksecret`. If it prints nothing, the CLI is not on the PATH: use the launcher that ships with this skill in its place, in every command:

```
${CLAUDE_SKILL_DIR}/../../scripts/asksecret
```

The launcher downloads the binary for this platform on first use and refuses it unless it matches the checksum recorded in the plugin.

## Flow

1. **Request.** Returns immediately with a URL.

   ```bash
   asksecret request --env-file .env --note "Stripe dashboard > Developers > API keys" STRIPE_SECRET_KEY:"Stripe secret key"
   ```

   - Arguments are `NAME` or `NAME:"Label shown on the form"`. Ask for several at once by listing them.
   - Flags go before the names.
   - `--env-file PATH` upserts `NAME='value'` into a dotenv file. Without it, each secret is stored as its own file under `~/.local/share/ask-for-secrets/` (or `--dir DIR`).
   - `--multiline NAME` for private keys, certificates, JSON service-account files.
   - `--note` tells the user where to find the value. Never put anything sensitive in it.
   - `--away` when the user is not sitting at the machine you are running on: they are driving this session from a phone, the web or another computer (Remote Control, a cloud session, SSH). A form served from this machine would not open for them.

   If the output is `status: needs a relay` (exit 4), no link was made: the user is away from this machine and no relay is configured. Ask them in chat which relay to use. The choices are a relay they run themselves, the public relay at `https://secrets.thecurve.io` run by The Curve, or, if they are in fact at this machine, none (`--mode local`). A relay only ever sees encrypted data, but the user is trusting its operator to serve the form unaltered, so the choice is theirs: never pick one for them. Save it with `asksecret relay set URL` and run the request again.

2. **Give the user the link and stop.** Once the request has printed its ID, start the wait as a separate background command with that ID (Bash with `run_in_background: true`), then put the `url:` line in your reply, exactly as printed, say what you are asking for and why, and end your turn.

   ```bash
   asksecret wait REQUEST_ID
   ```

   Never run the wait in the foreground: text you write before a blocking command may not reach the user, and they would be left with no link. If the output says `browser: opened on this machine`, tell them the form has also opened in their browser, and still give the link.

3. **Pick up the result.** You are notified when the background wait finishes, or the user replies first.

   - `status: received, NOT stored yet`: the value is held in memory and the user's page is showing a six-digit confirmation code. Ask the user for that code in chat (it is not a secret), then go to step 4. If the user has already sent you the code, go straight to step 4.
   - Exit 3: not answered within nine minutes. Start the wait again in the background if the link is still valid.
   - Exit 1: failed, expired or cancelled. Nothing was stored. Start a new request if it is still needed.

4. **Confirm**, with the code the user gives you.

   ```bash
   asksecret confirm REQUEST_ID 123-456
   ```

   Only now is the value written to disk. The code proves the value was typed by the user and not by someone else who saw the link. It must come from the user: never guess it, and never try to find it any other way. If the user says their page shows no code, or says the link was already used, the value did not come from them: run `asksecret cancel REQUEST_ID` and start a new request. Three wrong codes discard the value.

5. **Use it** through `asksecret exec`, which injects the secrets as environment variables and replaces their values in the command's output with `[REDACTED:NAME]`.

   ```bash
   asksecret exec --env-file .env -- npm run migrate
   asksecret exec --name GITHUB_TOKEN -- sh -c 'curl -sf -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user'
   ```

   Keep `$NAME` inside single quotes so the child shell expands it, not yours. Run programs through `asksecret exec --env-file .env -- ...` even when they load `.env` themselves, so that their output is redacted.

`asksecret list [--env-file PATH | --dir DIR]` shows which names are stored, without values. `asksecret cancel REQUEST_ID` abandons a request. `asksecret set --env-file PATH NAME=VALUE` sets a line that is not a secret (a port, a URL, a flag) in a dotenv file.

## Giving a secret to a person

Use this when a value has to reach a human: the first password of an account you created, a recovery code, a key for a colleague of the user. You still never see the value.

1. **Have the value stored without seeing it.** For a new password:

   ```bash
   asksecret generate NEW_USER_PASSWORD
   ```

   It stores a random 24-character password under that name (`--env-file` and `--dir` work as for a request; `--length N`, `--symbols` if the system demands punctuation). Then set it where it belongs through `asksecret exec`, with `$NAME` in single quotes, and never as a bare argument of your own command line. A value the user gave you through a request can be shared in the same way.

2. **Share it.**

   ```bash
   asksecret share --note "Password for the staging admin account; you will be asked to change it" --forget NEW_USER_PASSWORD:"Initial password"
   ```

   - It prints a `url:` line. The link opens **once**: the page shows the value after the recipient presses a button, and the stored copy is erased in the same step.
   - `--expires 24h` is how long the link waits (the default; up to `168h` through a relay). At the user's own machine with no relay, the link is served from this machine, opens only here and lasts 10 minutes by default (up to `1h`).
   - If the recipient is not at this machine (someone else, or the user on another device) the link must go through a relay: add `--away`. `status: needs a relay` (exit 4) is handled as in step 1 of the flow above: ask the user which relay, never pick one.
   - `--forget` removes the local copy once the link exists. Use it unless you still need the value afterwards.
   - `--note` is shown to the recipient and is the only thing that tells them what this is and who it is from, so always give one. Nothing sensitive goes in it.
   - The link is never opened in a browser for the user, even at their own machine: they open it from your reply.

3. **Give the link to the user**, exactly as printed, and say what it is, that it opens once, and when it expires. If it is for a third person, the user passes it on; tell them to send it over a channel only that person reads.

4. **Check that it arrived**, when it matters: `asksecret wait SHARE_ID` exits 0 once the link has been opened (and prints when), 3 while it is still unopened, 1 if it expired or was withdrawn. `asksecret cancel SHARE_ID` withdraws a link that has not been opened; if it reports `status: opened` instead, it was too late. `status: unknown` means the relay lost its record: ask the recipient whether they got it.

Rules for sharing:

- **Never open a share link yourself**, with a browser, `curl` or anything else, and never fetch it "to check that it works". Opening it uses it up and puts the value in front of you.
- Until it is opened, the link is as sensitive as the value. Put it in your reply to the user and nowhere else: not in a commit, a file, a ticket or a message you send on your own.
- If the recipient finds the link already opened and it was not them, the value has been seen by someone else. Replace it: generate a new one, set it, share again.
- Share only values that are meant for that person, and say in your reply which names you shared. Do not share a secret the user gave you with anyone but the user unless they ask you to.
- Where the system allows it, make an initial password one that must be changed at first sign-in.

## Rules

- Never read a file that holds a secret: no Read tool, `cat`, `head`, `grep`, `sed -n`, `source` followed by `echo`, or opening it in an editor. Do not use the Edit or Write tools on it either: they show you the file. To change a line that is not a secret in a dotenv file, use `asksecret set --env-file PATH NAME=VALUE`; to replace a secret, start a new `asksecret request`.
- A link that has been answered, opened, cancelled or has expired is finished. Never tell the user to open it again; start a new request or share.
- Never run something whose purpose is to reveal the value: `echo $NAME`, `printenv`, `env`, `set -x`, verbose or debug flags that dump headers or config.
- If `asksecret exec` says a value is too short to be redacted (under 6 characters), nothing protects it: only run commands that cannot print it. For `--env-file` the note lists every short entry, including ordinary settings.
- Redaction is a safety net, not permission. It catches the exact value (six characters or longer) and whole lines of a multi-line value. Encoded or transformed copies (base64, URL-encoded, JSON-escaped, a substring) pass through.
- Do not put a secret in a command line argument, a URL, a commit, a log message or a file that is tracked by git. Pass it by environment variable or by file path.
- If the destination is inside a repository, check the file is ignored (`git check-ignore -q .env`) and add it to `.gitignore` if not, before requesting.
- Never ask the user to paste a secret into the chat, and do not accept the offer if they make it: start a request instead. If a secret does land in the conversation, say so and recommend rotating it.
- Ask only for what the task needs, and say what each one is for.

## Modes

- **relay** (the default whenever a relay is configured): the form is served by a hosted relay that passes ciphertext along and cannot read it. The link is short and works from any device, including a phone.
- **local** (the default when no relay is configured, or with `--mode local`): the form is served from `127.0.0.1` by the helper itself and opens in the browser on this machine. No third party is involved. The link only works on this machine.

Both modes end with the confirmation code in step 4.

The relay address comes from `--relay`, `$ASKSECRET_RELAY`, or the saved setting (`asksecret relay show`, `asksecret relay set URL`, `asksecret relay unset`). Never fall back to asking for the value in chat.

## If something goes wrong

- `asksecret: command not found`: use the launcher described under "Running it". If that is missing too, tell the user to install the ask-for-secrets plugin, or to run `make install` in a checkout of its repository.
- `the downloaded binary does not match the recorded checksum`: the launcher refused a download. This is a safety stop. Do not work around it; tell the user.
- `warning: the relay's page differs from the one this asksecret version was built with`: the CLI and the relay are probably on different versions. The request still works in most cases. Pass the warning on to the user along with the link, and if their form shows an error, tell them asksecret or the relay needs updating.
- The user says the page shows an error or says the link was already used: cancel the request and start a new one. Never confirm a value the user did not submit.
