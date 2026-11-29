// asksecret collects secrets from a human through a browser form, end-to-end
// encrypted to a one-off key held by this process, and stores them on disk
// without ever printing them.
package main

import (
	"fmt"
	"os"
)

const usage = `asksecret - ask a human for secrets without them passing through the terminal

  asksecret request [flags] NAME[:label] ...   start a request, print the URL, return at once
  asksecret wait [--timeout 9m] ID             block until the request is answered
  asksecret ask [flags] NAME[:label] ...       request + wait in one foreground command
  asksecret confirm ID CODE                    store the value once the user gives the code from their page
  asksecret cancel ID                          abandon a request
  asksecret exec [flags] -- CMD ARGS...        run CMD with secrets as env vars, output redacted
  asksecret list [--dir D] [--env-file F]      show stored names (never values)
  asksecret generate [flags] NAME ...          store a new random password without showing it
  asksecret share [flags] NAME[:label] ...     give stored values to a person through a link that opens once
  asksecret relay [show | set URL | unset]     show or change the saved relay address
  asksecret set --env-file F NAME=VALUE ...    set non-secret lines in a dotenv file without displaying it

request/ask flags:
  --env-file PATH   upsert NAME='value' into this dotenv file (mode 0600)
  --dir DIR         write one file per secret, DIR/NAME (default: ~/.local/share/ask-for-secrets)
  --multiline NAME  use a multi-line input for NAME (repeatable; for keys, certificates)
  --note TEXT       shown on the form, e.g. where to find the value
  --ttl 10m         how long the link stays valid (max 30m)
  --mode auto       auto (relay if one is configured, else local) | local (form on 127.0.0.1) | relay
  --relay URL       relay base URL (or $ASKSECRET_RELAY, or ~/.config/ask-for-secrets/relay)
  --no-open         do not try to open the link in a browser on this machine
  --away            the user is not at this machine: never serve the form locally or open a browser here

generate flags:
  --env-file PATH / --dir DIR   where to store it (as for request)
  --length 24       characters (8 to 128); letters and digits that are hard to confuse
  --symbols         also use punctuation
  --force           replace a value that is already stored

share flags:
  --env-file PATH / --dir DIR   where the values are stored
  --note TEXT       shown to the recipient, e.g. what the password is for
  --expires 24h     how long the link waits to be opened (relay: up to 168h; local: up to 1h, default 10m)
  --forget          remove the local copy once the link exists
  --mode, --relay, --away   as for request (a share link is never opened in a browser from here)
  wait ID reports whether it was opened; cancel ID withdraws it

exec flags:
  --env-file PATH   load every variable from this dotenv file (repeatable)
  --name NAME       load NAME from --dir (repeatable)
  --dir DIR         directory for --name (default as above)
`

// version is set at release time.
var version = "dev"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch cmd, args := os.Args[1], os.Args[2:]; cmd {
	case "request":
		_, err = cmdRequest(args)
	case "ask":
		var id string
		if id, err = cmdRequest(args); err == nil {
			err = cmdWait([]string{"--timeout", "31m", id})
		}
	case "wait":
		err = cmdWait(args)
	case "confirm":
		err = cmdConfirm(args)
	case "cancel":
		err = cmdCancel(args)
	case "exec":
		err = cmdExec(args)
	case "list":
		err = cmdList(args)
	case "relay":
		err = cmdRelay(args)
	case "set":
		err = cmdSet(args)
	case "generate":
		err = cmdGenerate(args)
	case "share":
		err = cmdShare(args)
	case "_daemon":
		daemon()
	case "version", "--version":
		fmt.Println("asksecret", version)
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		if e, ok := err.(exitError); ok {
			os.Exit(int(e))
		}
		fmt.Fprintln(os.Stderr, "asksecret:", err)
		os.Exit(1)
	}
}

type exitError int

func (e exitError) Error() string { return fmt.Sprintf("exit %d", int(e)) }

type multiFlag []string

func (m *multiFlag) String() string     { return fmt.Sprint(*m) }
func (m *multiFlag) Set(s string) error { *m = append(*m, s); return nil }
