// Package store writes received secrets to disk and reads them back for exec.
// Nothing in here prints a value.
package store

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

var NameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

// DefaultDir is where secrets go when no destination is given.
func DefaultDir() string {
	if d := os.Getenv("ASKSECRET_DIR"); d != "" {
		return d
	}
	base := os.Getenv("XDG_DATA_HOME")
	if base == "" && runtime.GOOS == "windows" {
		base, _ = os.UserCacheDir() // %LocalAppData%
	}
	if base == "" {
		home, _ := os.UserHomeDir()
		base = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(base, "ask-for-secrets")
}

func writeAtomic(path string, data []byte) error {
	// Write through a symlink rather than replacing it with a regular file.
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		if real, err := filepath.EvalSymlinks(path); err == nil {
			path = real
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	// Named after the target so ignore rules such as ".env.*" cover it too.
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// WriteDir stores each value raw (no trailing newline) as dir/NAME, mode 0600.
func WriteDir(dir string, values map[string]string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for name, v := range values {
		if err := writeAtomic(filepath.Join(dir, name), []byte(v)); err != nil {
			return err
		}
	}
	return nil
}

func ReadDir(dir string, names []string) (map[string]string, error) {
	out := map[string]string{}
	for _, n := range names {
		if !NameRe.MatchString(n) {
			return nil, fmt.Errorf("invalid name %q", n)
		}
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			return nil, fmt.Errorf("secret %s is not stored in %s", n, dir)
		}
		out[n] = string(b)
	}
	return out, nil
}

func ListDir(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range ents {
		if e.Type().IsRegular() && NameRe.MatchString(e.Name()) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

var envLineRe = regexp.MustCompile(`^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$`)

func quoteEnv(v string) string {
	if !strings.ContainsAny(v, "'\n\r") {
		return "'" + v + "'"
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "`", "\\`", "\n", `\n`, "\r", `\r`)
	return `"` + r.Replace(v) + `"`
}

// UpsertEnv sets NAME=value lines in a dotenv file, replacing existing
// assignments in place and appending new ones. The file ends up mode 0600.
func UpsertEnv(path string, values map[string]string) error {
	var lines []string
	if b, err := os.ReadFile(path); err == nil {
		lines = strings.Split(strings.TrimRight(string(b), "\n"), "\n")
		if len(lines) == 1 && lines[0] == "" {
			lines = nil
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	seen := map[string]bool{}
	var out []string
	for _, l := range lines {
		if m := envLineRe.FindStringSubmatch(l); m != nil {
			if v, ok := values[m[2]]; ok {
				if !seen[m[2]] {
					out = append(out, m[1]+m[2]+"="+quoteEnv(v))
					seen[m[2]] = true
				}
				continue
			}
		}
		out = append(out, l)
	}
	names := make([]string, 0, len(values))
	for n := range values {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if !seen[n] {
			out = append(out, n+"="+quoteEnv(values[n]))
		}
	}
	return writeAtomic(path, []byte(strings.Join(out, "\n")+"\n"))
}

// ParseEnv reads a dotenv file: KEY=value, optional "export", single quotes
// literal, double quotes with backslash escapes, unquoted values trimmed with
// trailing " #comment" removed.
func ParseEnv(path string) (map[string]string, []string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	vals := map[string]string{}
	var order []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		m := envLineRe.FindStringSubmatch(sc.Text())
		if m == nil || strings.HasPrefix(strings.TrimSpace(sc.Text()), "#") {
			continue
		}
		if _, dup := vals[m[2]]; !dup {
			order = append(order, m[2])
		}
		vals[m[2]] = unquoteEnv(strings.TrimSpace(m[3]))
	}
	return vals, order, sc.Err()
}

func unquoteEnv(v string) string {
	switch {
	case len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'':
		return v[1 : len(v)-1]
	case len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"':
		var b strings.Builder
		in := v[1 : len(v)-1]
		for i := 0; i < len(in); i++ {
			if in[i] == '\\' && i+1 < len(in) {
				i++
				switch in[i] {
				case 'n':
					b.WriteByte('\n')
				case 'r':
					b.WriteByte('\r')
				default:
					b.WriteByte(in[i])
				}
				continue
			}
			b.WriteByte(in[i])
		}
		return b.String()
	}
	if i := strings.Index(v, " #"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	return v
}

// RemoveDir deletes stored values by name. A name that is not there is not an error.
func RemoveDir(dir string, names []string) error {
	for _, n := range names {
		if !NameRe.MatchString(n) {
			return fmt.Errorf("invalid name %q", n)
		}
		if err := os.Remove(filepath.Join(dir, n)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// RemoveEnv deletes the assignments of the given names from a dotenv file.
func RemoveEnv(path string, names []string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	drop := map[string]bool{}
	for _, n := range names {
		drop[n] = true
	}
	var out []string
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		if m := envLineRe.FindStringSubmatch(l); m != nil && drop[m[2]] {
			continue
		}
		out = append(out, l)
	}
	return writeAtomic(path, []byte(strings.Join(out, "\n")+"\n"))
}
