package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/imohiyoko/LLM_SecurityProxy/internal/audit"
	"github.com/imohiyoko/LLM_SecurityProxy/internal/config"
	"github.com/imohiyoko/LLM_SecurityProxy/internal/mask"
	"github.com/imohiyoko/LLM_SecurityProxy/internal/rules"
)

// Each profile masks with its own rules and allowlist.
func TestProfilesMaskDifferently(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(p, []byte(`
profiles:
  standard:
    listen: 127.0.0.1:9001
  strict:
    listen: 127.0.0.1:9002
    rulesets:
      enable: [builtin/network]
  light:
    listen: 127.0.0.1:9003
    rulesets:
      disable: [builtin/pii]
    allowlist: ['@example\.org$']
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(p, true)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := rules.Load(cfg.RuleDirs(dir))
	if err != nil {
		t.Fatal(err)
	}
	e := &env{cfg: cfg, catalog: catalog}
	eps, err := cfg.Endpoints()
	if err != nil {
		t.Fatal(err)
	}
	const text = "host 10.1.2.3 mail bob@corp.dev"
	want := map[string]int{"light": 0, "standard": 1, "strict": 2}
	for _, ep := range eps {
		det, allow, err := e.masking(ep)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(det.Find(text)); got != want[ep.Name] {
			t.Errorf("%s: %d matches, want %d", ep.Name, got, want[ep.Name])
		}
		if wantAllow := ep.Name == "light"; (len(allow) == 1) != wantAllow {
			t.Errorf("%s: allowlist %v", ep.Name, allow)
		}
	}
}

// Credentials are kept out of the audit file unless -audit-secrets.
func TestAuditHide(t *testing.T) {
	for _, c := range []struct {
		e    audit.Event
		hide bool
	}{
		{audit.Event{Rule: "builtin/credentials:aws_access_key"}, true},
		{audit.Event{Rule: "builtin/generic:password_assignment"}, true},
		{audit.Event{Rule: mask.ForeignPlaceholderRule}, true},
		{audit.Event{Known: true}, true},
		{audit.Event{Rule: "builtin/credentials:aws_access_key", Known: true}, true},
		{audit.Event{Rule: "builtin/pii:email"}, false},
		{audit.Event{Rule: "builtin/pii:email", Known: true}, false},
		{audit.Event{Rule: "my/rules:customer_id"}, false},
	} {
		if got := auditHide(c.e); got != c.hide {
			t.Errorf("auditHide(%+v) = %v, want %v", c.e, got, c.hide)
		}
	}
}

func TestServeAuditFlags(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte("listen: 127.0.0.1:0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"serve", "-config", p, "-audit-secrets"}); err == nil || !strings.Contains(err.Error(), "-audit") {
		t.Errorf("-audit-secrets without -audit: %v", err)
	}
	if err := run([]string{"serve", "-config", p, "-dry-run", "-1h"}); err == nil || !strings.Contains(err.Error(), "-dry-run") {
		t.Errorf("negative -dry-run: %v", err)
	}
}
