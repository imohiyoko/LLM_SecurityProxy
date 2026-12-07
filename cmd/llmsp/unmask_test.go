package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/imohiyoko/LLM_SecurityProxy/internal/placeholder"
	"github.com/imohiyoko/LLM_SecurityProxy/internal/testsecret"
)

func TestUnmask(t *testing.T) {
	cfg, ids := maskedSetup(t)
	name := placeholder.Format("NAME", ids["Status Report"])
	email := placeholder.Format("EMAIL", ids["bob@corp.dev"])
	token := placeholder.Format("GITHUB_TOKEN", ids[testsecret.GitHubToken()])
	unknown := placeholder.Format("EMAIL", "0123456789ab")
	input := "to " + email + ": " + name + "\nkey=" + token + "\nother " + unknown + "\n"

	run := func(in string, args ...string) (string, string) {
		t.Helper()
		var out, msg bytes.Buffer
		if err := unmaskText(append([]string{cfg}, args...), strings.NewReader(in), &out, &msg); err != nil {
			t.Fatal(err)
		}
		return out.String(), msg.String()
	}

	out, msg := run(input)
	want := "to bob@corp.dev: Status Report\nkey=" + token + "\nother " + unknown + "\n"
	if out != want {
		t.Errorf("got\n%q\nwant\n%q", out, want)
	}
	if !strings.Contains(msg, "restored 2") || !strings.Contains(msg, "kept 1 credential") || !strings.Contains(msg, "1 not in the store") {
		t.Errorf("summary: %q", msg)
	}

	out, msg = run(input, "-show-secrets")
	if !strings.Contains(out, "key="+testsecret.GitHubToken()+"\n") || !strings.Contains(msg, "restored 3") {
		t.Errorf("-show-secrets: %q %q", out, msg)
	}

	// Text without placeholders passes through unchanged.
	out, msg = run("nothing here\n")
	if out != "nothing here\n" || !strings.Contains(msg, "restored 0") {
		t.Errorf("plain text: %q %q", out, msg)
	}

	// A file argument is read instead of standard input.
	f := filepath.Join(t.TempDir(), "reply.txt")
	if err := os.WriteFile(f, []byte(name), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, _ = run("ignored", f); out != "Status Report" {
		t.Errorf("file: %q", out)
	}
}

func TestUnmaskNoStore(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfg, []byte("listen: 127.0.0.1:9001\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, msg bytes.Buffer
	err := unmaskText([]string{"-config=" + cfg}, strings.NewReader("x"), &out, &msg)
	if err == nil || !strings.Contains(err.Error(), "nothing masked yet") {
		t.Errorf("err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "master.key")); err == nil {
		t.Error("unmask created a key")
	}
}
