package store

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestEnvRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	os.WriteFile(path, []byte("# comment\nKEEP=1\nexport OLD=x\nOLD=dup\n"), 0o644)
	want := map[string]string{
		"OLD":     "plain-value",
		"QUOTE":   `it's "quoted"`,
		"DOLLAR":  "a$b`c\\d",
		"MULTI":   "line1\nline2 # not a comment\n",
		"SPACES":  "  padded  ",
		"HASH":    "abc #def",
		"EMPTY":   "",
		"UNICODE": "pässwörd-🔑",
	}
	if err := UpsertEnv(path, want); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", fi.Mode().Perm())
	}
	got, order, err := ParseEnv(path)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	raw, _ := os.ReadFile(path)
	if !bytes.Contains(raw, []byte("export OLD='plain-value'")) {
		t.Errorf("export prefix lost:\n%s", raw)
	}
	link := filepath.Join(filepath.Dir(path), "link.env")
	os.Symlink(path, link)
	if err := UpsertEnv(link, map[string]string{"VIA_LINK": "yes"}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(link); fi.Mode()&os.ModeSymlink == 0 {
		t.Error("symlink was replaced by a regular file")
	}
	if g, _, _ := ParseEnv(path); g["VIA_LINK"] != "yes" {
		t.Error("write through symlink did not reach the target")
	}
	if got["KEEP"] != "1" || order[0] != "KEEP" || order[1] != "OLD" {
		t.Errorf("existing lines not preserved in place: %v", order)
	}
	if len(order) != len(want)+1 {
		t.Errorf("duplicate assignment survived: %v", order)
	}
}

func TestDirRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "s")
	if err := WriteDir(dir, map[string]string{"A": "one\n", "B": "two"}); err != nil {
		t.Fatal(err)
	}
	got, err := ReadDir(dir, []string{"A", "B"})
	if err != nil || got["A"] != "one\n" || got["B"] != "two" {
		t.Fatalf("got %q, %v", got, err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "A")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", fi.Mode().Perm())
	}
	if _, err := ReadDir(dir, []string{"../etc/passwd"}); err == nil {
		t.Fatal("path traversal name accepted")
	}
	names, _ := ListDir(dir)
	if len(names) != 2 {
		t.Fatalf("list = %v", names)
	}
}
