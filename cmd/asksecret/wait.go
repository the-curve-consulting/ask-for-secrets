package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"asksecret/internal/store"
)

func cmdWait(args []string) error {
	fs := flag.NewFlagSet("wait", flag.ContinueOnError)
	timeout := fs.Duration("timeout", 9*time.Minute, "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: asksecret wait [--timeout 9m] ID")
	}
	deadline := time.Now().Add(*timeout)
	for {
		st, err := readStatus(fs.Arg(0))
		if err != nil {
			return err
		}
		if st.Kind == "share" {
			return waitShare(st, deadline)
		}
		switch st.State {
		case "confirm":
			fmt.Println("status: received, NOT stored yet")
			fmt.Println("the user's page now shows a confirmation code; ask them for it in chat")
			fmt.Printf("next: asksecret confirm %s CODE\n", st.ID)
			return nil
		case "done":
			fmt.Println("status: done")
			fmt.Printf("stored: %s in %s\n", strings.Join(st.Names, ", "), st.Dest)
			if st.Error != "" {
				fmt.Printf("note: %s before this one\n", st.Error)
			}
			fmt.Println("use: asksecret exec ... -- CMD   (never read the stored files directly)")
			os.Remove(statusPath(st.ID))
			return nil
		case "failed":
			fmt.Printf("status: failed\nreason: %s\nnothing was stored; start a new request\n", st.Error)
			os.Remove(statusPath(st.ID))
			return exitError(1)
		case "expired", "cancelled":
			if st.Error != "" {
				fmt.Printf("reason: %s\n", st.Error)
			}
			fmt.Printf("status: %s\nnothing was stored; start a new request if still needed\n", st.State)
			os.Remove(statusPath(st.ID))
			return exitError(1)
		}
		if !alive(st.PID) {
			fmt.Println("status: failed\nreason: the background helper is no longer running\nnothing was stored; start a new request")
			os.Remove(statusPath(st.ID))
			return exitError(1)
		}
		if time.Now().After(deadline) {
			fmt.Printf("status: waiting\nthe user has not answered yet; link valid until %s\nrun the same wait command again to keep waiting\n", st.Expires.Local().Format("15:04:05"))
			return exitError(3)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// cmdConfirm passes the code from the submitter's page to the helper, which
// only then writes the values to disk.
func cmdConfirm(args []string) error {
	if len(args) != 2 {
		return errors.New("usage: asksecret confirm ID CODE")
	}
	st, err := readStatus(args[0])
	if err != nil {
		return err
	}
	// The user may type the code before the helper has fetched their submission.
	for deadline := time.Now().Add(10 * time.Second); st.State == "waiting" && time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if st, err = readStatus(args[0]); err != nil {
			return err
		}
	}
	if st.State != "confirm" {
		return cmdWait([]string{"--timeout", "1s", st.ID})
	}
	if len(digits(args[1])) != 6 {
		return errors.New("the confirmation code is six digits, as shown on the user's page")
	}
	before := st.Attempts
	if err := writeFileAtomic(confirmPath(st.ID), []byte(args[1])); err != nil {
		return err
	}
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if st, err = readStatus(args[0]); err != nil {
			return err
		}
		if st.State != "confirm" {
			return cmdWait([]string{"--timeout", "1s", st.ID})
		}
		if st.Attempts > before {
			fmt.Printf("status: wrong code, nothing stored yet\nattempts left: %d\nask the user to read the code from their page again; if their page shows no code, they did not submit this value: run asksecret cancel %s and start again\n", confirmAttempts-st.Attempts, st.ID)
			return exitError(1)
		}
	}
	return errors.New("the background helper did not respond")
}

func cmdCancel(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: asksecret cancel ID")
	}
	st, err := readStatus(args[0])
	if err != nil {
		return err
	}
	if st.Kind == "share" {
		return cancelShare(st)
	}
	// The helper watches for this file; no signal is sent, so a stale or
	// forged pid in the status file cannot make this command hit another process.
	if (st.State == "waiting" || st.State == "confirm") && alive(st.PID) {
		if err := writeFileAtomic(cancelPath(st.ID), nil); err != nil {
			return err
		}
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			if cur, err := readStatus(st.ID); err != nil || (cur.State != "waiting" && cur.State != "confirm") {
				break
			}
		}
	}
	os.Remove(cancelPath(st.ID))
	os.Remove(statusPath(st.ID))
	fmt.Println("status: cancelled")
	return nil
}

func cmdList(args []string) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	dir := fs.String("dir", store.DefaultDir(), "")
	envFile := fs.String("env-file", "", "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var names []string
	var err error
	where := *dir
	if *envFile != "" {
		where = *envFile
		_, names, err = store.ParseEnv(*envFile)
	} else {
		names, err = store.ListDir(*dir)
	}
	if err != nil {
		return err
	}
	fmt.Printf("%d name(s) in %s\n", len(names), where)
	for _, n := range names {
		fmt.Println(n)
	}
	return nil
}

// cmdSet writes ordinary settings into a dotenv file that also holds secrets,
// so no general-purpose tool ever has to open that file.
func cmdSet(args []string) error {
	fs := flag.NewFlagSet("set", flag.ContinueOnError)
	envFile := fs.String("env-file", "", "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *envFile == "" || fs.NArg() == 0 {
		return errors.New("usage: asksecret set --env-file F NAME=VALUE ...   (for settings that are not secret; secrets go through asksecret request)")
	}
	values := map[string]string{}
	var names []string
	for _, a := range fs.Args() {
		name, value, ok := strings.Cut(a, "=")
		if !ok || !store.NameRe.MatchString(name) {
			return fmt.Errorf("expected NAME=VALUE, got %q", a)
		}
		values[name] = value
		names = append(names, name)
	}
	if err := store.UpsertEnv(*envFile, values); err != nil {
		return err
	}
	fmt.Printf("set %s in %s\n", strings.Join(names, ", "), *envFile)
	return nil
}
