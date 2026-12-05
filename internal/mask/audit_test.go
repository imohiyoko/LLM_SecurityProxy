package mask

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/imohiyoko/LLM_SecurityProxy/internal/audit"
	"github.com/imohiyoko/LLM_SecurityProxy/internal/placeholder"
	"github.com/imohiyoko/LLM_SecurityProxy/internal/testsecret"
)

type events struct {
	mu  sync.Mutex
	got []audit.Event
}

func (e *events) Record(ev audit.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.got = append(e.got, ev)
}

func (e *events) find(value string) (audit.Event, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, ev := range e.got {
		if ev.Value == value {
			return ev, true
		}
	}
	return audit.Event{}, false
}

// Every value masked, redacted or allowlisted is reported with its rule, its
// replacement and the text around it.
func TestAuditReportsMatches(t *testing.T) {
	m, _ := newMasker(t, `@corp\.dev$`)
	m.Profile = "work"
	rec := &events{}
	m.Audit = rec
	card := testsecret.Card()
	in := "mail alice@acme.io, bob@corp.dev, pay " + card + " now"
	out, err := m.String(in, Stats{}, nil)
	if err != nil {
		t.Fatal(err)
	}

	e, ok := rec.find("alice@acme.io")
	if !ok {
		t.Fatalf("email not reported: %+v", rec.got)
	}
	if e.Action != "masked" || e.Rule != "builtin/pii:email" || e.Kind != "EMAIL" || e.Profile != "work" || e.DryRun {
		t.Errorf("email event %+v", e)
	}
	if !strings.Contains(out, e.Replacement) || !placeholder.Pattern.MatchString(e.Replacement) {
		t.Errorf("replacement %q not in %q", e.Replacement, out)
	}
	// The context stops at the next match.
	if e.Before != "mail " || e.After != ", " {
		t.Errorf("context %q / %q", e.Before, e.After)
	}

	if e, ok := rec.find("bob@corp.dev"); !ok || e.Action != "allowlisted" || e.Replacement != "" {
		t.Errorf("allowlisted event %+v (found %v)", e, ok)
	}
	var red audit.Event
	for _, ev := range rec.got {
		if ev.Action == "redacted" {
			red = ev
		}
	}
	if red.Rule == "" || !strings.Contains(out, red.Replacement) || !strings.Contains(card, strings.TrimSpace(red.Value)[:4]) {
		t.Errorf("redacted event %+v", red)
	}
}

// A value matched only because it was masked before is reported as known,
// with the rule that first masked it.
func TestAuditKnownValue(t *testing.T) {
	m, _ := newMasker(t)
	rec := &events{}
	m.Audit = rec
	m.String(`password: "Tr0ub4dor&3x"`, Stats{}, nil)
	first, ok := rec.find("Tr0ub4dor&3x")
	if !ok || first.Known {
		t.Fatalf("first event %+v (found %v)", first, ok)
	}
	rec.got = nil
	m.String(`const p = "Tr0ub4dor&3x"`, Stats{}, nil)
	e, ok := rec.find("Tr0ub4dor&3x")
	if !ok || !e.Known || e.Rule != first.Rule || e.Kind != first.Kind || e.Replacement != first.Replacement {
		t.Fatalf("known event %+v, first %+v", e, first)
	}
}

// In a dry run the text passes unchanged and nothing is stored, but matches
// are counted and reported with the placeholder they would have got. Once
// it ends, the same text is masked: nothing unmasked was cached.
func TestDryRun(t *testing.T) {
	m, st := newMasker(t)
	now := time.Now()
	m.now = func() time.Time { return now }
	m.DryRunUntil = now.Add(time.Hour)
	rec := &events{}
	m.Audit = rec
	in := strings.Repeat("filler text ", 40) + "key " + testsecret.AWSAccessKey() + " mail alice@acme.io"
	stats, ids := Stats{}, IDs{}
	out, err := m.String(in, stats, ids)
	if err != nil {
		t.Fatal(err)
	}
	if out != in {
		t.Fatalf("dry run changed the text: %q", out)
	}
	if len(ids) != 0 {
		t.Errorf("dry run issued ids %v", ids)
	}
	if stats["EMAIL"] != 1 || stats["AWS_ACCESS_KEY"] != 1 || stats[DryRunStat] != 1 {
		t.Errorf("stats %v", stats)
	}
	if known, _ := st.Known(); len(known) != 0 {
		t.Errorf("dry run stored %q", known)
	}
	e, ok := rec.find("alice@acme.io")
	if !ok || !e.DryRun || e.Action != "masked" || e.Replacement != placeholder.Format("EMAIL", st.ID("alice@acme.io")) {
		t.Errorf("dry-run event %+v (found %v)", e, ok)
	}
	if !m.DryRun() {
		t.Error("DryRun() = false during the dry run")
	}

	now = now.Add(2 * time.Hour)
	if m.DryRun() {
		t.Error("DryRun() = true after it ended")
	}
	after, _ := m.String(in, Stats{}, nil)
	if strings.Contains(after, "alice@acme.io") || strings.Contains(after, testsecret.AWSAccessKey()) {
		t.Fatalf("not masked after the dry run: %q", after)
	}
	if !strings.Contains(after, e.Replacement) {
		t.Errorf("placeholder %s reported in the dry run differs from %q", e.Replacement, after)
	}
}

// Another value next to an audited one is not written as its context: it
// may be a credential the audit file hides.
func TestAuditContextStopsAtOtherMatches(t *testing.T) {
	m, _ := newMasker(t)
	rec := &events{}
	m.Audit = rec
	key := testsecret.AWSAccessKey()
	m.String("to alice@acme.io "+key+" ok", Stats{}, nil)
	e, ok := rec.find("alice@acme.io")
	if !ok {
		t.Fatalf("not reported: %+v", rec.got)
	}
	if e.Before != "to " || e.After != " " {
		t.Errorf("context %q / %q", e.Before, e.After)
	}
	k, ok := rec.find(key)
	if !ok || k.Before != " " || k.After != " ok" {
		t.Errorf("key event %+v", k)
	}
}

// A match overlapping an audited value and running past it (a password that
// holds an allowlisted address) is not written as its context either.
func TestAuditContextStopsAtOverlappingMatch(t *testing.T) {
	m, _ := newMasker(t, `^bob@corp\.dev$`)
	rec := &events{}
	m.Audit = rec
	secret := "Xq7#bob@corp.dev#Zz9"
	m.String(`password: "`+secret+`"`, Stats{}, nil)
	for _, e := range rec.got {
		if e.Value == secret {
			continue
		}
		if strings.Contains(e.Before+e.After, "Xq7") || strings.Contains(e.Before+e.After, "Zz9") {
			t.Errorf("overlapping secret in context of %+v", e)
		}
	}
	if _, ok := rec.find("bob@corp.dev"); !ok {
		t.Fatalf("address not reported: %+v", rec.got)
	}
}
