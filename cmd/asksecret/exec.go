package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"

	"asksecret/internal/store"
)

const minRedactLen = 6

// redactor replaces secret values in a stream. Matching is done on the raw
// bytes (so overlapping or nested secrets are covered as one span), and enough
// of the raw tail is held back that a value split across writes is still caught.
type redactor struct {
	w        io.Writer
	patterns [][]byte
	labels   [][]byte
	hold     int
	lineOK   bool // no pattern contains a newline, so complete lines can be flushed
	buf      []byte
}

func newRedactor(w io.Writer, values map[string]string) *redactor {
	r := &redactor{w: w, lineOK: true}
	add := func(name string, v []byte) {
		if len(v) < minRedactLen {
			return
		}
		r.patterns = append(r.patterns, v)
		r.labels = append(r.labels, []byte("[REDACTED:"+name+"]"))
		r.hold = max(r.hold, len(v)-1)
		if bytes.IndexByte(v, '\n') >= 0 {
			r.lineOK = false
		}
	}
	names := make([]string, 0, len(values))
	for n := range values {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		v := []byte(values[n])
		add(n, v)
		// Output often differs from the stored value by surrounding whitespace,
		// and multi-line values (keys, certificates) get printed line by line.
		if t := bytes.TrimSpace(v); len(t) != len(v) {
			add(n, t)
		}
		if bytes.ContainsAny(v, "\r\n") {
			for _, line := range bytes.FieldsFunc(v, func(c rune) bool { return c == '\n' || c == '\r' }) {
				add(n, bytes.TrimSpace(line))
			}
		}
	}
	return r
}

type span struct {
	start, end int
	label      []byte
}

// spans returns the merged, sorted regions of r.buf covered by any pattern.
func (r *redactor) spans() []span {
	var all []span
	for i, p := range r.patterns {
		for off := 0; ; {
			j := bytes.Index(r.buf[off:], p)
			if j < 0 {
				break
			}
			all = append(all, span{off + j, off + j + len(p), r.labels[i]})
			off += j + 1
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].start != all[j].start {
			return all[i].start < all[j].start
		}
		return all[i].end > all[j].end
	})
	var merged []span
	for _, s := range all {
		if n := len(merged); n > 0 && s.start < merged[n-1].end {
			merged[n-1].end = max(merged[n-1].end, s.end)
			continue
		}
		merged = append(merged, s)
	}
	return merged
}

func (r *redactor) emit(cut int, spans []span) error {
	var out []byte
	pos := 0
	for _, s := range spans {
		if s.end > cut {
			break
		}
		out = append(out, r.buf[pos:s.start]...)
		out = append(out, s.label...)
		pos = s.end
	}
	out = append(out, r.buf[pos:cut]...)
	r.buf = append(r.buf[:0], r.buf[cut:]...)
	_, err := r.w.Write(out)
	return err
}

func (r *redactor) Write(p []byte) (int, error) {
	r.buf = append(r.buf, p...)
	cut := len(r.buf) - r.hold
	if r.lineOK {
		cut = max(cut, bytes.LastIndexByte(r.buf, '\n')+1)
	}
	spans := r.spans()
	for _, s := range spans {
		// A match that reaches into the held tail may still grow; keep it whole.
		if s.start < cut && s.end > cut {
			cut = s.start
		}
	}
	if cut <= 0 {
		return len(p), nil
	}
	return len(p), r.emit(cut, spans)
}

func (r *redactor) Flush() { r.emit(len(r.buf), r.spans()) }

func cmdExec(args []string) error {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	dir := fs.String("dir", store.DefaultDir(), "")
	var envFiles, names multiFlag
	fs.Var(&envFiles, "env-file", "")
	fs.Var(&names, "name", "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("usage: asksecret exec [--env-file F] [--name N] -- CMD ARGS...")
	}
	if len(envFiles)+len(names) == 0 {
		return errors.New("give --env-file or --name so there is something to inject")
	}
	values := map[string]string{}
	var short []string
	for _, f := range envFiles {
		v, _, err := store.ParseEnv(f)
		if err != nil {
			return err
		}
		for k, x := range v {
			values[k] = x
			if len(x) < minRedactLen {
				short = append(short, k)
			}
		}
	}
	if len(short) > 0 {
		sort.Strings(short)
		fmt.Fprintf(os.Stderr, "asksecret: note: too short to be redacted from output (under %d characters): %s\n", minRedactLen, strings.Join(short, ", "))
	}
	v, err := store.ReadDir(*dir, names)
	if err != nil {
		return err
	}
	for k, x := range v {
		values[k] = x
		if len(x) < minRedactLen {
			fmt.Fprintf(os.Stderr, "asksecret: warning: %s is shorter than %d characters and will not be redacted from output\n", k, minRedactLen)
		}
	}

	cmd := exec.Command(fs.Arg(0), fs.Args()[1:]...)
	cmd.Env = os.Environ()
	for k, x := range values {
		cmd.Env = append(cmd.Env, k+"="+x)
	}
	cmd.Stdin = os.Stdin
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		return err
	}
	var wg sync.WaitGroup
	for _, p := range []struct {
		src io.Reader
		dst io.Writer
	}{{stdout, os.Stdout}, {stderr, os.Stderr}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := newRedactor(p.dst, values)
			io.Copy(r, p.src)
			r.Flush()
		}()
	}
	wg.Wait()
	if err := cmd.Wait(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return exitError(ee.ExitCode())
		}
		return err
	}
	return nil
}
