// Package mask replaces sensitive substrings with placeholders.
package mask

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/imohiyoko/LLM_SecurityProxy/internal/allow"
	"github.com/imohiyoko/LLM_SecurityProxy/internal/audit"
	"github.com/imohiyoko/LLM_SecurityProxy/internal/detect"
	"github.com/imohiyoko/LLM_SecurityProxy/internal/placeholder"
	"github.com/imohiyoko/LLM_SecurityProxy/internal/store"
)

// MinKnownLen is the shortest previously stored value that is masked by
// exact match. Shorter values would mask unrelated text.
const MinKnownLen = 6

// ForeignPlaceholderRule is recorded as the rule of placeholder-shaped text
// that this store did not issue, which is masked as a whole.
const ForeignPlaceholderRule = "llmsp:foreign-placeholder"

// cacheMinLen: only strings at least this long are memoized. Conversation
// history is resent on every turn, so long tool results repeat constantly.
const cacheMinLen = 256

const cacheMaxEntries = 4096

// Stats counts masked values per kind, and under AllowedStat the matches
// left unmasked because they are allowlisted.
type Stats map[string]int

// AllowedStat is the Stats key of allowlisted matches. Kinds are upper case,
// so it is never one.
const AllowedStat = "allowlisted"

// DryRunStat is the Stats key counting strings passed through unmasked
// because of a dry run (see Masker.DryRunUntil).
const DryRunStat = "dry_run"

// IDs is the set of placeholder IDs issued while masking one request. Only
// these may be restored in the response to that request: a placeholder is
// not a bearer token for its value in any other request.
type IDs map[string]bool

// Masker is safe for concurrent use.
type Masker struct {
	det   *detect.Detector
	store *store.Store
	allow []*regexp.Regexp

	known knownIndex

	mu    sync.Mutex
	cache map[cacheKey]cached

	// Profile is recorded with each value this masker stores first, so
	// `llmsp masked list` can tell which profile masked it. Exact entries
	// limited to a profile apply when it is this one.
	Profile string
	// Exact, if set, holds values never to mask, matched exactly (`llmsp
	// allow add`). They can change while the masker runs.
	Exact        *allow.Watcher
	exactVersion uint64 // Exact's version the cache was computed with; mu

	// Audit, if set, is told of every value matched (masked, redacted or
	// allowlisted), to evaluate the rules. A string masked before is served
	// from the cache and not reported again.
	Audit Auditor
	// DryRunUntil: until then, nothing is masked. Matches are found and
	// reported to Audit and counted in Stats as usual, but the text is
	// returned as it is and nothing is stored. Set it before use.
	DryRunUntil time.Time
	now         func() time.Time // test hook; time.Now if nil

	afterMask func() // test hook: runs between masking and caching
}

// Auditor receives what the masker matched. *audit.Log is one.
type Auditor interface {
	Record(audit.Event)
}

// auditContext is how many characters around a value an audit event carries.
const auditContext = 24

// DryRun reports whether masking is suspended now (see DryRunUntil).
func (m *Masker) DryRun() bool {
	if m.DryRunUntil.IsZero() {
		return false
	}
	now := time.Now
	if m.now != nil {
		now = m.now
	}
	return now().Before(m.DryRunUntil)
}

// cacheKey: a value masked as a field (Field with a matching rule) is cached
// apart from the same string masked on its own.
type cacheKey struct {
	field string
	s     string
}

type cached struct {
	out   string
	stats Stats
	ids   []string
	// version is the store's known-list version out was computed with.
	version uint64
	// exact is the Exact version out was computed with.
	exact uint64
}

// cacheMaxDelta: a cached result older than this many stored values is
// recomputed rather than checked against each of them.
const cacheMaxDelta = 64

// New creates a masker. Values matching any allow pattern are never masked.
func New(det *detect.Detector, st *store.Store, allow []*regexp.Regexp) *Masker {
	return &Masker{det: det, store: st, allow: allow, cache: map[cacheKey]cached{}}
}

type span struct {
	start, end int
	kind       string
	rule       string // full ID of the rule that matched; empty if none
	keep       bool   // existing placeholder: protect, do not mask
	known      bool   // a value stored before, found by exact match
	field      bool   // whole value of a field: lowest priority, see mask
	escapes    bool   // field value read from text: split at backslash escapes
	// redact: replace by a redaction token, never store (detect.ModeRedact)
	redact              bool
	keepFirst, keepLast int
	unlinkable          bool
}

// String masks s, adds what it masked to stats and the placeholder IDs it
// issued to ids. ids may be nil.
func (m *Masker) String(s string, stats Stats, ids IDs) (string, error) {
	return m.run(cacheKey{s: s}, nil, stats, ids)
}

// Field masks value as the value of a field named key, where the name is
// known from structure (a JSON object member, a header, a query parameter)
// rather than written in the text. If a field rule matches the name, the
// whole value is masked as well as anything String would mask in it.
func (m *Masker) Field(key, value string, stats Stats, ids IDs) (string, error) {
	whole := m.det.Field(key, value)
	ck := cacheKey{s: value}
	if len(whole) > 0 {
		ck.field = "\x00" + key // never equal to the empty field of String
	}
	return m.run(ck, whole, stats, ids)
}

// run masks ck.s with the extra matches found by the caller.
func (m *Masker) run(ck cacheKey, extra []detect.Match, stats Stats, ids IDs) (string, error) {
	s := ck.s
	if s == "" {
		return s, nil
	}
	known, version := m.store.Known()
	var exact uint64
	if m.Exact != nil {
		// Results cached before the allowed values changed may mask a value
		// now allowed, or leave one unmasked that no longer is.
		exact = m.Exact.Version()
		m.mu.Lock()
		if exact > m.exactVersion {
			m.cache = map[cacheKey]cached{}
			m.exactVersion = exact
		}
		m.mu.Unlock()
	}

	// A dry run neither uses nor fills the cache: its results are unmasked
	// text, which must not be served once it ends.
	dry := m.DryRun()
	if len(s) >= cacheMinLen && !dry {
		m.mu.Lock()
		c, ok := m.cache[ck]
		m.mu.Unlock()
		if ok && c.exact == exact && m.stillValid(s, c.version, known, version) {
			if c.version != version {
				m.mu.Lock()
				if cur, ok := m.cache[ck]; ok && cur.version < version {
					cur.version = version
					m.cache[ck] = cur
				}
				m.mu.Unlock()
			}
			for k, n := range c.stats {
				stats[k] += n
			}
			addIDs(ids, c.ids)
			return c.out, nil
		}
	}

	m.known.update(known)
	local := Stats{}
	var issued []string
	out, err := m.mask(s, extra, local, &issued, dry)
	if err != nil {
		return "", err
	}
	if dry {
		local[DryRunStat]++
	}
	for k, n := range local {
		stats[k] += n
	}
	addIDs(ids, issued)

	if m.afterMask != nil {
		m.afterMask()
	}
	if len(s) >= cacheMinLen && !dry {
		// out was computed with the known values of version, so it is cached
		// under version: a later lookup checks it against every value stored
		// since, by this call or a concurrent one. A result already cached
		// under a newer version is kept.
		m.mu.Lock()
		if cur, ok := m.cache[ck]; exact == m.exactVersion && (!ok || cur.version <= version) {
			if !ok && len(m.cache) >= cacheMaxEntries {
				m.cache = map[cacheKey]cached{}
			}
			m.cache[ck] = cached{out: out, stats: local, ids: issued, version: version, exact: exact}
		}
		m.mu.Unlock()
	}
	return out, nil
}

// stillValid reports whether a result for s computed with the known values
// of version from still holds with those of version to. It does unless s
// holds a value stored in between, in a form the known-value pass finds, or
// the ID of one: a placeholder for it is now one this store issued.
func (m *Masker) stillValid(s string, from uint64, known []string, to uint64) bool {
	if from == to {
		return true
	}
	if from > to || to-from > cacheMaxDelta {
		return false
	}
	for _, v := range known[from:to] {
		if strings.Contains(s, m.store.ID(v)) {
			return false
		}
		if len(v) < MinKnownLen {
			continue
		}
		if strings.Contains(s, v) || needsJSONEscape(v) && strings.Contains(s, jsonEscaped(v)) {
			return false
		}
	}
	return true
}

func addIDs(ids IDs, add []string) {
	if ids == nil {
		return
	}
	for _, id := range add {
		ids[id] = true
	}
}

// mask masks s. extra are matches found by the caller from structure, in
// addition to the detector's. In a dry run s is returned as it is, and
// nothing is stored.
func (m *Masker) mask(s string, extra []detect.Match, stats Stats, issued *[]string, dry bool) (string, error) {
	var spans []span
	// Only a placeholder this store issued, written exactly as issued, is
	// protected. Anything else of that shape is masked as a whole: its kind
	// segment can carry an uppercase token (an AWS key, say) that detectors
	// miss there, because `_` defeats their \b. Masking round-trips, so the
	// client still gets the text back unchanged.
	for _, sub := range placeholder.Pattern.FindAllStringSubmatchIndex(s, -1) {
		kind, id := s[sub[2]:sub[3]], s[sub[4]:sub[5]]
		if stored, ok := m.store.Kind(id); ok && stored == kind {
			spans = append(spans, span{start: sub[0], end: sub[1], keep: true})
		} else {
			spans = append(spans, span{start: sub[0], end: sub[1], kind: "SECRET", rule: ForeignPlaceholderRule})
		}
	}
	// A redaction token from an earlier turn is kept as it is: it holds
	// nothing to restore, and masking it again would nest tokens. Only a
	// token this store wrote is kept: its MAC covers the kind, the kept
	// characters and the value tag. Anything else of that shape is ordinary
	// text, and a secret in its kind or kept part is masked as usual.
	for _, sub := range placeholder.RedactedPattern.FindAllStringSubmatchIndex(s, -1) {
		kind, kept := s[sub[2]:sub[3]], ""
		if sub[4] >= 0 {
			kept = s[sub[4]:sub[5]]
		}
		tag, mac := s[sub[6]:sub[7]], s[sub[8]:sub[9]]
		if len(kept)-1 <= placeholder.MaxKept && mac == m.store.RedactMAC(kind, kept, tag) {
			spans = append(spans, span{start: sub[0], end: sub[1], keep: true})
		}
	}
	for _, d := range m.det.Find(s) {
		spans = append(spans, fromMatch(d, d.Field))
	}
	for _, d := range extra {
		spans = append(spans, fromMatch(d, false))
	}
	// Values seen before, e.g. a secret the model wrote back into code after
	// we unmasked it, which no longer has the context a detector needs. A
	// match inside a longer run of letters and digits is a different value
	// and is left to the detectors.
	//
	// A value is also found in its JSON-escaped form (a quote as \"): that is
	// how it was restored into JSON source, such as OpenAI function call
	// arguments, which the client sends back as it got them. The placeholder
	// stands for the text matched, escapes included, like any span: restoring
	// it gives back exactly that text in whatever context it was in (a string
	// literal, a shell command).
	m.known.find(s, func(start, end int, v string) {
		// A form other than the value itself (its JSON escape) is stored as
		// a value of its own: give it the kind and rule of the value it
		// stands for, so it is listed (and hidden) like that value, also
		// when the value was stored before rules were recorded.
		sp := span{start: start, end: end, kind: "KNOWN", known: true}
		if end-start != len(v) {
			id := m.store.ID(v)
			if k, ok := m.store.Kind(id); ok {
				sp.kind = k
			}
			sp.rule = m.store.Rule(id)
		}
		spans = append(spans, sp)
	})
	// Every match, to keep other values out of an audited value's context.
	var matched []span
	if m.Audit != nil {
		matched = slices.Clone(spans)
	}
	// Allowed values are dropped before overlaps are resolved, so that an
	// allowed span never hides a secret inside it.
	var fields []span
	kept := spans[:0]
	var allowedAt map[[2]int]bool
	for _, sp := range spans {
		switch {
		case !sp.keep && m.allowed(s[sp.start:sp.end]):
			if !allowedAt[[2]int{sp.start, sp.end}] {
				if allowedAt == nil {
					allowedAt = map[[2]int]bool{}
				}
				allowedAt[[2]int{sp.start, sp.end}] = true
				stats[AllowedStat]++
				m.audit(s, sp, matched, "allowlisted", "", dry)
			}
		// A field value to redact is not split around other spans like a
		// field value to restore: redacting it whole hides whatever it
		// contains and stores none of it.
		case sp.field && !sp.redact:
			fields = append(fields, sp)
		default:
			kept = append(kept, sp)
		}
	}
	spans = kept
	if len(spans) == 0 && len(fields) == 0 {
		return s, nil
	}

	// Protected spans win, then redacted ones, then earlier, then longer.
	sort.Slice(spans, func(i, j int) bool {
		a, b := spans[i], spans[j]
		if a.keep != b.keep {
			return a.keep
		}
		if a.redact != b.redact {
			return a.redact
		}
		if a.start != b.start {
			return a.start < b.start
		}
		if a.end-a.start != b.end-b.start {
			return a.end-a.start > b.end-b.start
		}
		return false
	})
	var chosen []span
	for _, sp := range spans {
		if !overlapsAny(sp, chosen) {
			chosen = append(chosen, sp)
			continue
		}
		// A redacted span that overlaps another chosen one, and a span that
		// loses to a redacted one (a known value, or a restore rule matching
		// more than the redacted text), are masked in what is left of them,
		// so their other end is not sent in plaintext. The pieces keep the
		// span's mode: a redacted remainder is redacted, not stored.
		if !sp.keep && (sp.redact || overlapsRedacted(sp, chosen)) {
			for _, p := range pieces(s, sp, chosen) {
				if !overlapsAny(p, chosen) && !m.allowed(s[p.start:p.end]) {
					chosen = append(chosen, p)
				}
			}
		}
	}
	// A field value is masked last, in what the other spans leave of it: it
	// can run past a secret it contains (a value cut short at `=` inside a
	// URL password) or around a placeholder, and masking it whole would drop
	// the other span and leave its tail in plaintext.
	sort.Slice(fields, func(i, j int) bool {
		if fields[i].start != fields[j].start {
			return fields[i].start < fields[j].start
		}
		return fields[i].end-fields[i].start > fields[j].end-fields[j].start
	})
	for _, f := range fields {
		for _, p := range pieces(s, f, chosen) {
			if !m.allowed(s[p.start:p.end]) {
				chosen = append(chosen, p)
			}
		}
		// A value read from text holds its escapes (Jane \"JD\" Doe); store
		// it unescaped too, so the known-value pass finds it in decoded text.
		// Not when part of it was redacted: that part must not be stored.
		if v := s[f.start:f.end]; !dry && f.escapes && !f.redact && !overlapsRedacted(f, chosen) && strings.ContainsRune(v, '\\') {
			if u := unescape(v); len(u) >= MinKnownLen {
				if _, _, err := m.store.PutFrom(f.kind, u, m.origin(f)); err != nil {
					return "", err
				}
			}
		}
	}
	sort.Slice(chosen, func(i, j int) bool { return chosen[i].start < chosen[j].start })

	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, sp := range chosen {
		if sp.keep {
			continue
		}
		v := s[sp.start:sp.end]
		if sp.redact {
			tok := m.redacted(sp, v, s)
			stats[placeholder.NormalizeKind(sp.kind)]++
			m.audit(s, sp, matched, "redacted", tok, dry)
			if dry {
				continue
			}
			b.WriteString(s[last:sp.start])
			b.WriteString(tok)
			last = sp.end
			continue
		}
		var id, kind string
		if dry {
			// The placeholder it would get, without storing the value.
			id, kind = m.store.ID(v), placeholder.NormalizeKind(sp.kind)
			if k, ok := m.store.Kind(id); ok {
				kind = k
			}
		} else {
			var err error
			id, kind, err = m.store.PutFrom(sp.kind, v, m.origin(sp))
			if err != nil {
				return "", err
			}
		}
		ph := placeholder.Format(kind, id)
		stats[kind]++
		m.audit(s, sp, matched, "masked", ph, dry)
		if dry {
			continue
		}
		b.WriteString(s[last:sp.start])
		b.WriteString(ph)
		last = sp.end
		*issued = append(*issued, id)
	}
	if dry {
		return s, nil
	}
	b.WriteString(s[last:])
	return b.String(), nil
}

// audit reports the span sp of s to m.Audit, if set. The context around it
// stops short of any other match, so that a value hidden from the audit
// file (a credential) is not written as another value's context.
func (m *Masker) audit(s string, sp span, matched []span, action, replacement string, dry bool) {
	if m.Audit == nil {
		return
	}
	v := s[sp.start:sp.end]
	from := sp.start - len(lastRunes(s[:sp.start], auditContext))
	to := sp.end + len(firstRunes(s[sp.end:], auditContext))
	for _, o := range matched {
		if o.start < sp.end && sp.start < o.end {
			// Overlaps the value: what it covers past the value is not
			// context either.
			if o.start < sp.start {
				from = sp.start
			}
			if o.end > sp.end {
				to = sp.end
			}
			continue
		}
		if o.end <= sp.start && o.end > from {
			from = o.end
		}
		if o.start >= sp.end && o.start < to {
			to = o.start
		}
	}
	e := audit.Event{
		Profile:     m.Profile,
		Action:      action,
		DryRun:      dry,
		Rule:        sp.rule,
		Kind:        placeholder.NormalizeKind(sp.kind),
		Value:       v,
		Replacement: replacement,
		Before:      s[from:sp.start],
		After:       s[sp.end:to],
	}
	if sp.known {
		// Matched because it was masked before: report the kind and rule it
		// was first masked with, if recorded.
		e.Known = true
		id := m.store.ID(v)
		if k, ok := m.store.Kind(id); ok {
			e.Kind = k
		}
		if e.Rule == "" {
			e.Rule = m.store.Rule(id)
		}
	}
	m.Audit.Record(e)
}

func firstRunes(s string, n int) string {
	for i := range s {
		if n == 0 {
			return s[:i]
		}
		n--
	}
	return s
}

func lastRunes(s string, n int) string {
	i := len(s)
	for i > 0 && n > 0 {
		_, w := utf8.DecodeLastRuneInString(s[:i])
		i -= w
		n--
	}
	return s[i:]
}

// standalone reports whether s[start:end] is not part of a longer run of
// ASCII letters and digits, which would be a different value that merely
// contains a known one (a card number followed by more digits). Other
// characters are boundaries, as for \b in the rules: Japanese text puts no
// space between words (カード番号1234..., 田中さん). A letter after a
// backslash (\n) or the last digit of a percent escape (%3D) ends an escape,
// not a word, so a value right after one is still standalone.
func standalone(s string, start, end int) bool {
	if isWord(s[start]) && start > 0 && isWord(s[start-1]) && !endsEscape(s, start-1) {
		return false
	}
	return !(isWord(s[end-1]) && end < len(s) && isWord(s[end]))
}

func isWord(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

// endsEscape reports whether the byte at i ends a backslash or percent escape.
// A backslash escapes i only if it is not itself escaped: in \\n the n is
// literal.
func endsEscape(s string, i int) bool {
	n := 0
	for j := i - 1; j >= 0 && s[j] == '\\'; j-- {
		n++
	}
	if n%2 == 1 {
		return true
	}
	return i >= 2 && s[i-2] == '%' && isHex(s[i-1]) && isHex(s[i])
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func overlapsAny(sp span, chosen []span) bool {
	for _, c := range chosen {
		if sp.start < c.end && c.start < sp.end {
			return true
		}
	}
	return false
}

// pieces returns what is left of the field span f once the chosen spans are
// cut out of it, split at backslash escapes if f was read from text, and
// trimmed of spaces. Pieces without a letter or digit are dropped, unless
// f is redacted.
func pieces(s string, f span, chosen []span) []span {
	var out []span
	add := func(start, end int) {
		for start < end && (s[start] == ' ' || s[start] == '\t') {
			start++
		}
		for end > start && (s[end-1] == ' ' || s[end-1] == '\t') {
			end--
		}
		// A piece of a redacted value is hidden whatever it holds: a
		// remainder of symbols is still part of the value.
		if start < end && (f.redact || strings.IndexFunc(s[start:end], func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) >= 0) {
			p := f
			p.start, p.end, p.field, p.escapes = start, end, false, false
			out = append(out, p)
		}
	}
	start := f.start
	for i := f.start; i < f.end; {
		if c, ok := covering(i, chosen); ok {
			add(start, i)
			i = min(c.end, f.end)
			start = i
			continue
		}
		// Escapes split a value to restore, so each piece restores anywhere.
		// A redacted value is not restored: its escapes stay in its pieces.
		if f.escapes && !f.redact && s[i] == '\\' && i+1 < f.end {
			add(start, i)
			_, w := utf8.DecodeRuneInString(s[i+1:])
			i += 1 + w
			start = i
			continue
		}
		i++
	}
	add(start, f.end)
	return out
}

func covering(i int, chosen []span) (span, bool) {
	for _, c := range chosen {
		if c.start <= i && i < c.end {
			return c, true
		}
	}
	return span{}, false
}

// unescape removes backslash escapes (\" \' \\).
func unescape(v string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if v[i] == '\\' && i+1 < len(v) {
			i++
		}
		b.WriteByte(v[i])
	}
	return b.String()
}

func (m *Masker) allowed(v string) bool {
	for _, re := range m.allow {
		if re.MatchString(v) {
			return true
		}
	}
	return m.Exact != nil && m.Exact.Allowed(m.Profile, v)
}

// needsJSONEscape reports whether jsonEscaped(v) differs from v; it is the
// cheap check run for every known value on every string.
func needsJSONEscape(v string) bool {
	for i := 0; i < len(v); i++ {
		if c := v[i]; c < 0x20 || c == '"' || c == '\\' {
			return true
		}
	}
	return !utf8.ValidString(v) || strings.ContainsAny(v, "\u2028\u2029")
}

// jsonEscaped is v as it appears inside a JSON string literal, with <, > and
// & left as they are (as unmask.JSONString writes them).
func jsonEscaped(v string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.Encode(v)
	b := bytes.TrimRight(buf.Bytes(), "\n")
	return string(b[1 : len(b)-1])
}

func (m *Masker) origin(sp span) store.Origin {
	return store.Origin{Rule: sp.rule, Profile: m.Profile}
}

func fromMatch(d detect.Match, escapes bool) span {
	return span{
		start: d.Start, end: d.End, kind: d.Kind, rule: d.Rule, field: d.Field, escapes: escapes,
		redact: d.Redact, keepFirst: d.KeepFirst, keepLast: d.KeepLast, unlinkable: d.Unlinkable,
	}
}

// redacted returns the redaction token for v, found in s at sp. The tag is
// the start of the value's keyed ID, computed but not stored, so the same
// value gets the same token every turn and different values different ones.
// For an unlinkable span the ID is of the value, its offset and the whole
// string it was found in: history is resent byte for byte, so a record keeps
// its token from turn to turn, but the same value in another record, or
// another message, gets another one. The kept characters
// are letters and digits from each end, and only when the value has more
// than twice as many: a short value shows nothing.
func (m *Masker) redacted(sp span, v, s string) string {
	var alnum []byte
	for i := 0; i < len(v); i++ {
		if isWord(v[i]) {
			alnum = append(alnum, v[i])
		}
	}
	first, last := "", ""
	if keep := sp.keepFirst + sp.keepLast; keep > 0 && len(alnum) > 2*keep {
		first = string(alnum[:sp.keepFirst])
		last = string(alnum[len(alnum)-sp.keepLast:])
	}
	kind := placeholder.NormalizeKind(sp.kind)
	id := v
	if sp.unlinkable {
		id = "llmsp unlinkable\x00" + v + "\x00" + strconv.Itoa(sp.start) + "\x00" + s
	}
	tag := m.store.ID(id)[:placeholder.RedactedTagLen]
	kept := ""
	if first != "" || last != "" {
		kept = first + "*" + last
	}
	return placeholder.FormatRedacted(kind, kept, tag, m.store.RedactMAC(kind, kept, tag))
}

func overlapsRedacted(sp span, chosen []span) bool {
	for _, c := range chosen {
		if c.redact && sp.start < c.end && c.start < sp.end {
			return true
		}
	}
	return false
}
