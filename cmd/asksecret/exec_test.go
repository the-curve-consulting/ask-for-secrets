package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRedactorAcrossChunkBoundaries(t *testing.T) {
	values := map[string]string{"TOKEN": "sk-live-0123456789", "INNER": "0123456789", "PEM": "BEGIN\nmiddle\nEND", "TINY": "abc"}
	input := "start sk-live-0123456789 mid 0123456789 and BEGIN\nmiddle\nEND tail abc sk-live-0123456789"
	for chunk := 1; chunk <= len(input); chunk++ {
		var out bytes.Buffer
		r := newRedactor(&out, values)
		for i := 0; i < len(input); i += chunk {
			r.Write([]byte(input[i:min(i+chunk, len(input))]))
		}
		r.Flush()
		got := out.String()
		for _, leak := range []string{"0123456789", "sk-live", "middle"} {
			if strings.Contains(got, leak) {
				t.Fatalf("chunk %d: leaked %q in %q", chunk, leak, got)
			}
		}
		if !strings.HasPrefix(got, "start [REDACTED:TOKEN] mid [REDACTED:INNER] and ") || !strings.HasSuffix(got, " tail abc [REDACTED:TOKEN]") {
			t.Fatalf("chunk %d: got %q", chunk, got)
		}
	}
}

func TestRedactorOverlapsAndVariants(t *testing.T) {
	run := func(values map[string]string, input string, chunk int) string {
		var out bytes.Buffer
		r := newRedactor(&out, values)
		for i := 0; i < len(input); i += chunk {
			r.Write([]byte(input[i:min(i+chunk, len(input))]))
		}
		r.Flush()
		return out.String()
	}
	nested := map[string]string{"URL": "postgres://admin:s3cretpw@db.internal/x", "PW": "s3cretpw"}
	overlap := map[string]string{"A": "abcdefgh", "B": "efghijkl"}
	pem := map[string]string{"KEY": "-----BEGIN KEY-----\nMIIEvQIBADANBg\nkqhkiG9w0BAQEF\n-----END KEY-----\n"}
	for chunk := 1; chunk <= 60; chunk++ {
		for _, leak := range []string{"s3cretpw", "admin", "db.internal"} {
			if got := run(nested, "x postgres://admin:s3cretpw@db.internal/x y s3cretpw", chunk); strings.Contains(got, leak) {
				t.Fatalf("chunk %d: nested secret leaked %q in %q", chunk, leak, got)
			}
		}
		if got := run(overlap, "abcdefghijkl", chunk); strings.ContainsAny(got, "abcdefghijkl") {
			t.Fatalf("chunk %d: overlapping secrets leaked: %q", chunk, got)
		}
		// Printed without the trailing newline, with CRLF, and one line alone.
		for _, in := range []string{strings.TrimSpace(pem["KEY"]), strings.ReplaceAll(pem["KEY"], "\n", "\r\n"), "head: MIIEvQIBADANBg"} {
			if got := run(pem, in, chunk); strings.Contains(got, "MIIEvQ") || strings.Contains(got, "kqhkiG") {
				t.Fatalf("chunk %d: key material leaked: %q", chunk, got)
			}
		}
	}
}

func TestRedactorFlushesCompleteLines(t *testing.T) {
	var out bytes.Buffer
	r := newRedactor(&out, map[string]string{"TOKEN": strings.Repeat("x", 40)})
	r.Write([]byte("progress line\n"))
	if out.String() != "progress line\n" {
		t.Fatalf("line was held back: %q", out.String())
	}
}
