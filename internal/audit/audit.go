// Package audit writes what the masker matched to a local JSON Lines file,
// so the masking can be evaluated: each line holds the original value, the
// rule that matched it and what it was replaced with.
//
// The file holds the values in plaintext. It is created readable by its
// owner only, and never written anywhere else.
package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"sync"
	"time"
)

// Event is one value the masker matched in a request.
type Event struct {
	Time    time.Time `json:"time"`
	Profile string    `json:"profile,omitempty"`
	// Action is what was done with the value: "masked" (a placeholder that
	// is restored in the response), "redacted" (a token, never stored) or
	// "allowlisted" (left as it is). In a dry run nothing is replaced and
	// Action is what would have been done.
	Action string `json:"action"`
	DryRun bool   `json:"dry_run,omitempty"`
	// Rule is the full ID of the rule that matched (builtin/pii:email). For
	// a value matched because it was masked before (Known), it is the rule
	// that masked it first, or empty if that was not recorded.
	Rule  string `json:"rule"`
	Kind  string `json:"kind"`
	Known bool   `json:"known,omitempty"`
	// Value is the matched text, or a note that it is hidden.
	Value  string `json:"value"`
	Hidden bool   `json:"hidden,omitempty"`
	// Replacement is the placeholder or redaction token sent instead (or that
	// would have been sent, in a dry run). Empty when allowlisted.
	Replacement string `json:"replacement,omitempty"`
	// Before and After are a few characters of the text around the value,
	// to judge whether the match was right. Omitted for hidden values.
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

// MaxSeen is how many distinct events a Log remembers so as to write each
// once. Past it the memory starts over, and events repeat.
const MaxSeen = 100_000

// Log appends events to a file. It is safe for concurrent use.
//
// Conversation history is resent on every turn, so the same value is matched
// again and again; a Log writes each (profile, action, rule, value,
// replacement) once.
type Log struct {
	// Hide, if set, reports whether the value of e is a credential not to be
	// written. Its Value is then replaced by a note, and Before and After
	// are dropped.
	Hide func(e Event) bool
	// OnError, if set, is called once, with the first write error.
	OnError func(error)

	mu   sync.Mutex
	f    *os.File
	enc  *json.Encoder
	seen map[key]bool
	err  error
}

type key struct{ profile, action, rule, value, replacement string }

// Open opens path for appending, creating it with mode 0600. An existing
// file that others can read or write is refused: it may already have
// leaked, or be about to.
func Open(path string) (*Log, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("audit: %s is not a regular file", path)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 && !insecurePermsOK {
		f.Close()
		return nil, fmt.Errorf("audit: %s is accessible to others (mode %#o); chmod 600 it or use another file", path, perm)
	}
	enc := json.NewEncoder(f)
	enc.SetEscapeHTML(false)
	return &Log{f: f, enc: enc, seen: map[key]bool{}}, nil
}

// insecurePermsOK: file modes mean nothing on some platforms (Windows).
var insecurePermsOK = runtime.GOOS == "windows"

// Record writes e unless it was written before. A write error is kept and
// returned by Err and Close; masking goes on.
func (l *Log) Record(e Event) {
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	e.Time = e.Time.UTC().Truncate(time.Millisecond)
	// Events are told apart by the value itself, also when it is hidden.
	k := key{e.Profile, e.Action, e.Rule, e.Value, e.Replacement}
	if l.Hide != nil && l.Hide(e) {
		e.Value = fmt.Sprintf("(hidden: credential, %d bytes; serve with -audit-secrets to write it)", len(e.Value))
		e.Hidden = true
		e.Before, e.After = "", ""
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen[k] || l.f == nil {
		return
	}
	if len(l.seen) >= MaxSeen {
		l.seen = map[key]bool{}
	}
	l.seen[k] = true
	if err := l.enc.Encode(e); err != nil && l.err == nil {
		l.err = err
		if l.OnError != nil {
			l.OnError(err)
		}
	}
}

// Err returns the first write error.
func (l *Log) Err() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}

// Close closes the file.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return l.err
	}
	err := l.f.Close()
	l.f = nil
	return errors.Join(l.err, ignoreClosed(err))
}

func ignoreClosed(err error) error {
	if errors.Is(err, fs.ErrClosed) {
		return nil
	}
	return err
}
