# LLM Security Proxy (llmsp)

A local proxy that masks sensitive values before they leave your machine for an
LLM API, and restores them in the response.

```
coding agent (Claude Code, ...) ──► llmsp (127.0.0.1) ──► [corporate proxy] ──► LLM API
                                    mask request  ◄──────────────────────────  unmask response
```

- Secrets in prompts **and in what the agent reads** (file contents, command
  output, tool results) are replaced with placeholders such as
  `__LLMSP_AWS_ACCESS_KEY_3f9a1c2b5d0e__`.
- Originals are stored locally, encrypted (AES-256-GCM). Only placeholders reach the API.
- The model is told what placeholders are and to copy them verbatim.
- Placeholders in the model's reply — text **and tool call arguments** — are
  restored before the agent sees them, so files and commands get the real values.

> Status: early MVP. Supported APIs, streaming and non-streaming: Anthropic
> Messages, OpenAI Chat Completions and OpenAI Responses (Codex).

## Quick start

```sh
go install github.com/imohiyoko/LLM_SecurityProxy/cmd/llmsp@latest
llmsp                       # listens on 127.0.0.1:8787

# in another shell
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787
export NO_PROXY=127.0.0.1,localhost   # if you also set HTTPS_PROXY
claude
```

Outbound traffic uses `HTTPS_PROXY` / `HTTP_PROXY`, or `upstream.proxy` in the
config. See [`config.example.yaml`](config.example.yaml).

`GET /_llmsp/health` is answered by llmsp itself, never forwarded: `200
{"status":"ok"}` when the listener can run its rules and write its database,
`503 {"status":"error","error":"masking"|"store"}` otherwise; the cause is in
the log. Use it from scripts and hooks to tell a working proxy from a port that
is merely open.

### One endpoint per client

`profiles` runs several listeners in one process, each with its own upstream
(base URL, outbound proxy, CA file, credential headers). Point each client at
its own port:

```yaml
upstream:                 # defaults for every profile
  base_url: https://api.anthropic.com
profiles:
  claude:
    listen: 127.0.0.1:8787
  codex:
    listen: 127.0.0.1:8788
    upstream:
      base_url: https://api.openai.com/v1
      auth_headers: [Authorization]
```

To run a single profile, possibly on another port, use
`llmsp serve -profile codex [-listen 127.0.0.1:9000]`; only that profile's
settings are checked. Separate processes on one data directory share the key
and database, and pick up values the others learned within a second; one
process serving every profile shares them at once.

Log lines carry `profile=<name>`. All profiles share one key and database, so a
value gets the same placeholder whichever client sent it; a response still only
restores the placeholders issued for its own request.

Each profile can also mask differently. Its `rulesets.enable` / `disable`
override the top-level selection for the IDs they name, and its `allowlist` is
added to the top-level one:

```yaml
profiles:
  standard:               # the top-level rules
    listen: 127.0.0.1:8787
  strict:
    listen: 127.0.0.1:8788
    rulesets:
      enable: [builtin/network]
  light:
    listen: 127.0.0.1:8789
    rulesets:
      disable: [builtin/pii]
```

A value masked once by any profile is still masked by exact match in every
profile, whatever its rules, so a lighter profile never sends what a stricter
one has already masked. `llmsp profiles` lists the listeners with the number of
rules each applies, and `llmsp rules list -profile NAME` /
`llmsp rules test -profile NAME FILE` show one profile's rules.

### One port, a profile per client

`routes` picks the profile per request on the top-level `listen` address, so
every client can use the same port. The first route whose conditions all hold
wins; a request no route matches uses the top-level settings. Profiles used
only through routes need no `listen`.

```yaml
listen: 127.0.0.1:8787
upstream:
  base_url: https://api.anthropic.com
profiles:
  claude:
    rulesets:
      enable: [builtin/network]
  codex:
    upstream:
      base_url: https://api.openai.com/v1
      auth_headers: [Authorization]
  cline:
    rulesets:
      disable: [builtin/pii:name]
routes:
  - client: claude-code       # Claude Code: ANTHROPIC_BASE_URL=http://127.0.0.1:8787
    profile: claude
  - client: codex             # Codex: base_url = "http://127.0.0.1:8787"
    profile: codex
  - path_prefix: /cline       # Cline: base URL http://127.0.0.1:8787/cline
    profile: cline
  - header: {X-Llmsp-Profile: '^strict$'}
    profile: claude
```

Conditions:

- `client` recognises a client by headers it sends: `claude-code` by
  `X-Claude-Code-Session-Id` (documented in Claude Code's LLM gateway
  protocol), `codex` by an `Originator` header starting with `codex` (set by
  the Codex CLI), `cline` by `X-Title: Cline` (sent to Cline's own API only).
- `header` maps header names to RE2 patterns; an empty pattern only requires
  the header. Clients can add one: Claude Code with `ANTHROPIC_CUSTOM_HEADERS`,
  Codex with `http_headers` in its model provider, Cline's OpenAI Compatible
  provider with custom headers. Headers named `X-Llmsp-*` are never forwarded.
- `path_prefix` works with any client whose base URL can be set; the prefix is
  removed before forwarding.

The upstream base URL already holds the API path, so point Codex at the bare
address (`http://127.0.0.1:8787`, no `/v1`); it then requests `/responses`.
`llmsp profiles` lists the routes in matching order with each profile's rule
count. The health endpoint answers on the routing port, and below a path
prefix for that route's profile.

### Evaluating the masking

To judge whether the rules mask the right things, have the proxy write every
value it matches, with the rule, to a local file:

```sh
llmsp serve -audit ~/llmsp-audit.jsonl                  # mask as usual, and record
llmsp serve -audit ~/llmsp-audit.jsonl -dry-run 30m     # mask NOTHING for 30 minutes, only record
```

Each line is one match. A value resent with the conversation history is
written once per run for each profile, action, rule and replacement it is
found with, so the same value can take several lines; after 100,000 distinct
lines in one run, the memory of what was written starts over and lines may
repeat. Count lines as matches, not as distinct values:

```json
{"time":"2026-12-05T12:34:21.938Z","profile":"default","action":"masked","rule":"builtin/pii:email","kind":"EMAIL","value":"bob@corp.dev","replacement":"__LLMSP_EMAIL_69bb8850122e__","before":"mail ","after":" about the release"}
```

- `action` is `masked` (placeholder, restored in the reply), `redacted`
  (token, never restored) or `allowlisted` (left as it is). With
  `"dry_run": true` it is what *would* have been done: the value was sent
  as it is. `rule` is the rule
  that matched; with `"known": true` the value was matched because it was
  masked before, and `rule` is the one that masked it first.
- `before` and `after` are up to 24 characters around the value, to tell a
  right match from a wrong one. They stop short of any other match, so a
  hidden credential next to a value is not written as its context.
- Values of `builtin/credentials` and `builtin/generic` are written as
  `(hidden: ...)` unless `-audit-secrets` is given.
- The file holds the values **in plaintext**. It is created with mode 0600 and
  an existing file others can read is refused. On Windows file modes are not
  checked: put the file in a folder only you can read (check its ACL). Delete
  it when you are done. A failed write is logged once; masking goes on.
- `-dry-run D` sends requests upstream **unmasked** for D from startup (the
  `proxied` log line carries `dry_run=true`, and `masked=` counts what would
  have been masked); masking resumes by itself after D, or when restarted
  without the flag. Use it only with an upstream you may send the raw values to.
- A wrong match goes to `llmsp allow add` (one value) or the profile's
  `allowlist` (a pattern); `llmsp rules test FILE` checks a text without the
  proxy.

### Relaxing for a while

Keep strict profiles in force and switch to a looser one only for a set time.
A profile with `relax` may serve the requests routed to the profiles it
`replaces`; how long is set per profile:

```yaml
profiles:
  strict: {}
  loose:
    rulesets:
      disable: [builtin/pii:name]
    relax:
      replaces: [strict, default]   # default: requests no route matched
      default: 1h                   # when -for is not given
      max: 8h                       # longest allowed
routes:
  - client: claude-code
    profile: strict
```

```sh
llmsp relax loose            # for relax.default
llmsp relax -for 2h loose    # up to relax.max
llmsp relax                  # what is in effect, and for how long
llmsp relax -off             # end it now
```

The state is `relax.json` in the data directory. The running proxy reads it
within a second and checks the expiry on every request, so a relaxation ends on
time even across restarts; an unreadable or over-long one is ignored. Requests
served this way are logged with `relaxed_from` and `relaxed_until`, and the
start and end are logged once. Only the routing listener relaxes; a profile's
own `listen` is not affected.

Requests are masked whatever the API. Placeholders are restored in JSON
replies of any API, and in streamed replies of Anthropic Messages, OpenAI Chat
Completions and OpenAI Responses, including tool call arguments; streams in
other formats pass through unchanged. The placeholder
notice goes into the system prompt (Anthropic), a leading system message
(Chat Completions) or a leading developer message in `input` (Responses).

## Rules

Detection rules are grouped into **rulesets**, YAML files with an ID. A rule is
addressed as `<ruleset id>:<rule id>`, e.g. `builtin/pii:email`.

| Ruleset | Default | Contents |
|---|---|---|
| `builtin/credentials` | on | private keys (PEM, PGP), AWS keys, GitHub / GitLab / Slack (incl. app-level) / Anthropic / OpenAI / Google / Stripe / npm tokens, Slack webhooks, JWTs, passwords in URLs (`scheme://user:pass@host`), `Authorization` header credentials |
| `builtin/pii` | on | e-mail addresses, card numbers (Luhn-checked, redacted: last four digits kept, never stored), person names by field name (`userName`, `display_name`, `FULL_NAME`, ...) |
| `builtin/generic` | on | `password=` / `api_key:` / `HF_TOKEN=` style assignments (also `:=`, `=>`, XML elements, PHP `define()`) |
| `builtin/network` | off | IPv4 addresses |

Add your own rulesets as `*.yaml` files in `rules.d/` next to your config (see
[`examples/rules.d/example.yaml`](examples/rules.d/example.yaml)): literal
values (host names, customer names, ...) or regular expressions, each with its
own allow patterns, or field names (`keys:`) whose values are masked whole
however the name is spelled. A file with the same ID as a built-in ruleset replaces it.
Turn rulesets or single rules on and off in `config.yaml`:

```yaml
rulesets:
  enable: [builtin/network]
  disable: [builtin/pii:email]
```

```sh
llmsp rules list              # every rule, on/off, and where it came from
llmsp rules test notes.txt    # what would be masked (nothing is stored or sent)
```

A value that was masked once is masked everywhere afterwards, even without the
context that first revealed it, unless it is part of a longer run of ASCII letters
and digits (`<card number>2112` is a different value and is left as it is).

### Finding what was masked

When something is masked that should not be, find the value and the rule that
caught it:

```sh
llmsp masked list                    # newest first: placeholder, rule, profile, time, value
llmsp masked list -since 2h -rule builtin/pii -show
llmsp masked list -grep status       # values containing "status"
llmsp masked show __LLMSP_NAME_b050417708ad__   # one value, by placeholder or ID
```

- Values are printed shortened (`"Sta"… (13 chars)`) unless `-show`. Values
  masked by `builtin/credentials` or `builtin/generic` are not printed at all
  unless `-show-secrets`.
- `rule` is the rule that masked the value first; a value stored before this
  was recorded shows `-`. A value matched again later only as a known value
  keeps its first rule.
- Redacted values (card numbers by default) are never stored, so they are not
  listed; use `llmsp rules test` on the text instead.
- `log_masked_ids: true` in `config.yaml` adds the placeholder IDs masked in
  each request to its `proxied` log line (`masked_ids=...`), to look them up
  with `llmsp masked show`.
- When the upstream answers with an error status (4xx or 5xx), the `proxied`
  log line also carries the first 1 KiB of the response body (`body=...`), as
  received: placeholders in it are not restored.

### Never masking a value again

```sh
llmsp allow add __LLMSP_NAME_b050417708ad__   # shows the value and rule, asks y/N
llmsp allow add -value build-42                # a value not stored (yet, or redacted)
llmsp allow add -profile codex __LLMSP_...__   # for one profile only
llmsp allow list                               # numbered
llmsp allow rm 2                               # or: -value V [-profile P]
```

- The value is matched exactly: wherever a rule or the known-value pass finds
  exactly this text, it is left as it is. A longer value that contains it is
  masked as before. For anything broader, use `allowlist` patterns in
  `config.yaml`, which also apply to stored values. A rule's own `allow:`
  patterns only stop that rule's new matches; a value already stored is
  still masked.
- Entries are kept in plain text in `allow.json` in the data directory (mode
  0600), so you can review them. A running proxy reads the file again within a
  second; no restart. If the file cannot be read, nothing in it is allowed, and
  the proxy logs an error. Each `proxied` log line counts the matches left
  unmasked this way and by `allowlist` (`allowlisted=N`).
- Confirmation is asked on the terminal. Without one (a script, or an agent's
  shell), `-yes` is required; such entries are marked `(-yes)` in `allow list`
  and the proxy logs a warning for them.
- A value masked by `builtin/credentials` or `builtin/generic` also needs
  `-force`, and is never printed by `allow add` or `allow list`.
- The value stays in the store; `llmsp allow rm` makes it masked again.

### Tiers: the range of a value without the value

Some values have no format of their own and too many possible values to list,
such as salaries, or so few that the model gains nothing from a bare
placeholder, such as a disability grade. A rule with `tiers` still masks the
value, but adds the label of the first tier it falls into to the kind, so the
model can tell the range or class and reason with it:

```yaml
rules:
  - id: salary
    kind: SALARY
    keys: [salary, annual_income, 年収]
    tiers:
      - {label: under_3m, below: 300万}     # also 3000000, 3M, ¥3,000,000
      - {label: 3m_6m, below: 600万}
      - {label: 6m_plus, at_least: 600万}   # below + at_least for a range
  - id: disability
    kind: DISABILITY
    keys: [disability_grade]
    tiers:
      - {label: severe, values: [1級, 2級]}
      - {label: moderate, match: '^[3-4]級$'}
      - {label: other}                     # no condition: everything else, last
```

`salary: 4,500,000円` becomes `salary: __LLMSP_SALARY_3M_6M_1a2b3c4d5e6f__`.
Amounts are read with `,` separators, a currency sign or code, `k` / `M` /
`B` suffixes and `千` / `万` / `億` units (`1億2000万`, `$120k`, `30万円/月`).
A value that is not an amount (`非公開`, `500万〜600万`) is taken by no amount
tier; if no later tier takes it, it is masked with the plain kind (`SALARY`).
Tiers work with `keys`, `pattern` and `values` rules alike.

Like every rule, a tiered rule sees text: file contents, command output and
string values. A bare JSON number in tool arguments (`{"salary": 4500000}`)
is not a string and is passed as it is. A value shorter than 6 bytes (`2級`
is 4) is masked in its field but not when it shows up again in free text,
as for any field rule.

A tier label tells the model something about the value on purpose: choose
tiers no finer than you are willing to share. A value keeps the kind it was
first masked with, so changing the tiers does not relabel values already in
the store.

### Modes: restore, redact, approximate

Each rule sets how its matches are masked with `mode`:

| Mode | The model sees | Stored | Restored in replies |
|---|---|---|---|
| `restore` (default) | `__LLMSP_EMAIL_3f9a1c2b5d0e__` | yes, encrypted | yes |
| `redact` | `[REDACTED:CREDIT_CARD:*1234:0a1b2c3d.4e5f6a7b]` | no | no |
| `approximate` | `__LLMSP_SALARY_ABOUT_4500K_3f9a1c2b5d0e__` | yes, encrypted | yes |

```yaml
rules:
  - id: account
    kind: BANK_ACCOUNT
    keys: [account_number]
    mode: redact
    keep_last: 3          # keep_first / keep_last: up to 10 letters and digits in all
  - id: salary
    kind: SALARY
    keys: [salary, 年収]
    mode: approximate
    digits: 2             # significant digits, default 2: 4,523,000円 → 4500K
```

- `redact` is for values the agent should never get back, such as card
  numbers: `builtin/pii` redacts them and keeps the last four digits. The
  token's tag tells different values apart without revealing them; the same
  value gets the same token every turn. Characters are kept only when the
  value has more than twice as many letters and digits, so a short value
  shows nothing. Since the value is not stored, it is not masked by exact
  match later: it is redacted wherever its rule finds it, and only there.
  To keep card numbers restorable (to write test fixtures, say), copy
  `builtin/pii` and, in both card rules, set `mode: restore` and remove
  `keep_last`, which is only valid with `redact`.
- Values with few possible choices (a disability grade, yes / no health
  flags) leak through equality: the same value always gets the same tag, so
  three distinct tags across a hundred records show who shares a grade, and
  one known grade gives away the rest. The keyed ID itself cannot be
  reversed or brute-forced without the local key. `link: context` derives a
  redaction tag from the value and the text it was found in, so the same
  value in two records gets two tokens while a record resent as history
  keeps its token every turn. Do not add `tiers` to such a rule unless the
  label is meant to be seen.

  ```yaml
  - id: disability
    kind: SENSITIVE
    keys: [disability_grade, 障害等級]
    mode: redact
    link: context
  ```

  Values masked by their field name in structured tool arguments have no
  surrounding text, so there the tag is the same for the same value.
- `approximate` writes the amount, rounded, into the kind (`K`, `M`, `B`,
  `T` for thousands to trillions). A value that is not an amount gets the
  plain kind. It is an alternative to `tiers` and cannot be combined with
  them; `redact` can, and the token then carries the tier label.
- `llmsp rules list` shows each rule's mode.

### Sharing rulesets with a team

Rulesets are plain files, so a team can keep them in a private repository and
point every member's config at a checkout:

```
team-llmsp-rules/          # private repository, cloned by each member
  org-hosts.yaml           # id: org/hosts
  hosts.txt                # values_file of org/hosts, resolved next to it
  org-fields.yaml          # id: org/fields
```

```yaml
# each member's config.yaml
rulesets:
  dirs: [~/src/team-llmsp-rules]
```

- Only the rules are shared. `config.yaml` is per user (there is no include),
  so each member adds the `dirs` entry and their own `enable` / `disable`.
- Use a namespaced ruleset ID (`org/...`). Two user ruleset files with the
  same ID are an error, across `rules.d` and every directory in `dirs`, so
  personal additions need their own ID (`me/...`).
- A shared ruleset can ship with `default: false` and be turned on per user
  with `rulesets.enable`. A shared file with a built-in ID (`builtin/pii`)
  replaces that built-in ruleset for everyone who uses it.
- Rules are read at start-up. After pulling changes, restart llmsp, then check
  with `llmsp rules list` (state and source of every rule) and
  `llmsp rules test FILE`.
- Never share `master.key` or `llmsp.db`. They hold the real values masked on
  one machine and are specific to it.

## How it works

See [docs/design.md](docs/design.md). In short:

- Placeholder IDs are an HMAC of the value, so the same value always gets the
  same placeholder. History is resent every turn; deterministic masking keeps it
  consistent and keeps prompt caching effective.
- Streaming responses are unmasked incrementally. A tail that might be the start
  of a placeholder is held back until it is complete.
- Requests that cannot be inspected (non-JSON, compressed) are rejected, not forwarded.
- Thinking blocks are passed through unmodified (they are signed).

## Limitations

- The model cannot compute with a masked value (e.g. derive a subnet from an IP).
- If the model alters a placeholder (re-cases, splits, encodes it), it cannot be restored.
- Only traffic sent through the proxy is protected. Web fetches, MCP servers and
  other tools that talk to the network directly are out of scope.
- Detection is pattern-based. It reduces exposure; it does not guarantee it.
- Anyone who can reach the listener can read restored values, so it only listens on loopback by default.
- Placeholders are restored in tool call arguments too. A prompt injection that
  gets the model to put a placeholder from the request into a tool call that
  sends data out (a fetch, a shell command) delivers the real value there.
- `thinking` / `redacted_thinking` / `reasoning` blocks and scalar protocol
  fields (`id`, `name`, `model`, `call_id`, base64 `data`, ...) are forwarded
  unmasked: the API rejects edited thinking blocks, and the others are
  identifiers, not content. A client that puts a secret there sends it as is.
- An agent that can run commands on your machine can run `llmsp allow add
  -yes` (or edit `allow.json` or `config.yaml`) and stop a value being masked.
  Entries added with `-yes` are logged as a warning; review `allow.json`
  entries with `llmsp allow list`. Changes to `allowlist` in `config.yaml`
  are not listed there: check that file itself.
- Routing picks a configured profile from headers and path prefixes the client
  sends. It is a convenience, not an enforcement boundary: any process that can
  reach the listener can choose among the profiles those routes expose.

## Contributing

```sh
git config core.hooksPath .githooks   # gitleaks + private denylist on commit
go test ./...
```

This is a public repository. Do not commit environment-specific values:
keep them in your own config and ruleset files. Test fixtures build fake credentials at run
time (`internal/testsecret`) so the repository contains no secret-looking literals.

The commit hooks check staged changes and commit messages against a private
denylist at `~/.config/llmsp/denylist.txt` (one term per line), which is never
committed. Without the default file, the check is skipped unless `CI` is
non-empty and not `false`, in which case it fails. An explicitly set
`LLMSP_DENYLIST` must name an existing file. To run the check in CI, write the
list from a secret to a file and set `LLMSP_DENYLIST` to that file's path.

CI runs `gofmt`, `go vet`, `go test -race`, gitleaks and govulncheck on every
pull request.
