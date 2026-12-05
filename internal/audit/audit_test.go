package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func readEvents(t *testing.T, path string) []Event {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []Event
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("line %q: %v", sc.Text(), err)
		}
		out = append(out, e)
	}
	return out
}

// Each distinct event is written once, as a JSON line, to a file only its
// owner can read.
func TestLogWritesOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	e := Event{Action: "masked", Rule: "builtin/pii:email", Kind: "EMAIL", Value: "a@b.jp", Replacement: "__LLMSP_EMAIL_0123456789ab__"}
	l.Record(e)
	l.Record(e)
	e2 := e
	e2.Profile = "work"
	l.Record(e2)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	l.Record(e) // after Close: ignored
	got := readEvents(t, path)
	if len(got) != 2 || got[0].Value != "a@b.jp" || got[0].Time.IsZero() || got[1].Profile != "work" {
		t.Fatalf("events %+v", got)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(path)
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("mode %v", fi.Mode().Perm())
		}
	}

	// Appends on reopen.
	l, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Record(Event{Action: "redacted", Value: "x"})
	l.Close()
	if got := readEvents(t, path); len(got) != 3 {
		t.Fatalf("%d events after reopen", len(got))
	}
}

func TestLogHide(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Hide = func(e Event) bool { return strings.HasPrefix(e.Rule, "builtin/credentials:") }
	l.Record(Event{Action: "masked", Rule: "builtin/credentials:aws", Value: "AKIAsecret", Before: "key=", After: " end"})
	// A different hidden value of the same length is still its own line.
	l.Record(Event{Action: "masked", Rule: "builtin/credentials:aws", Value: "AKIAsecreu"})
	l.Record(Event{Action: "masked", Rule: "builtin/pii:email", Value: "a@b.jp"})
	l.Close()
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), "AKIAsecret") || strings.Contains(string(b), "key=") {
		t.Fatalf("hidden value written: %s", b)
	}
	got := readEvents(t, path)
	if len(got) != 3 || !got[0].Hidden || !got[1].Hidden || got[2].Hidden || got[2].Value != "a@b.jp" {
		t.Fatalf("events %+v", got)
	}
}

func TestOpenRefusesSharedFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no file modes")
	}
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if l, err := Open(path); err == nil {
		l.Close()
		t.Fatal("opened a file others can read")
	}
	if l, err := Open(t.TempDir()); err == nil {
		l.Close()
		t.Fatal("opened a directory")
	}
}

func TestLogReportsWriteError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var reported []error
	l.OnError = func(err error) { reported = append(reported, err) }
	l.f.Close() // writes now fail
	l.Record(Event{Value: "a"})
	l.Record(Event{Value: "b"})
	if len(reported) != 1 || l.Err() == nil {
		t.Fatalf("reported %v, Err %v", reported, l.Err())
	}
}
