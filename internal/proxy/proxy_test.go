package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/imohiyoko/LLM_SecurityProxy/internal/mask"
	"github.com/imohiyoko/LLM_SecurityProxy/internal/placeholder"
	"github.com/imohiyoko/LLM_SecurityProxy/internal/rules"
	"github.com/imohiyoko/LLM_SecurityProxy/internal/store"
	"github.com/imohiyoko/LLM_SecurityProxy/internal/testsecret"
)

type fixture struct {
	logs     *bytes.Buffer
	proxy    *httptest.Server
	masker   *mask.Masker
	store    *store.Store
	received chan []byte
	requests chan *http.Request
}

// newFixture starts a fake upstream that records request bodies and replies
// with respond(body).
func newFixture(t *testing.T, respond func(w http.ResponseWriter, body []byte)) *fixture {
	t.Helper()
	f := &fixture{logs: &bytes.Buffer{}, received: make(chan []byte, 4), requests: make(chan *http.Request, 4)}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		f.received <- b
		f.requests <- r
		respond(w, b)
	}))
	t.Cleanup(up.Close)

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	f.store = st
	det, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(up.URL)
	srv := &Server{
		Upstream:     u,
		Client:       up.Client(),
		Masker:       mask.New(det, st, nil),
		Resolver:     st,
		Health:       st.Check,
		AuthHeaders:  []string{"Authorization", "X-Api-Key"},
		InjectNotice: true,
		Log:          slog.New(slog.NewTextHandler(f.logs, nil)),
	}
	f.masker = srv.Masker
	f.proxy = httptest.NewServer(srv)
	t.Cleanup(f.proxy.Close)
	return f
}

func requestBody(secret string) string {
	return fmt.Sprintf(`{
	"model": "claude-test",
	"stream": true,
	"system": [{"type": "text", "text": "You are helpful."}],
	"messages": [
		{"role": "user", "content": "deploy with %[1]s"},
		{"role": "assistant", "content": [
			{"type": "thinking", "thinking": "keep %[1]s verbatim", "signature": "sig"},
			{"type": "tool_use", "id": "tu_1", "name": "write", "input": {"name": "%[1]s", "path": "a.txt"}}
		]},
		{"role": "user", "content": [
			{"type": "tool_result", "tool_use_id": "tu_1", "content": [{"type": "text", "text": "cat: %[1]s"}]}
		]}
	]
}`, secret)
}

func TestRequestMaskedAndStreamUnmasked(t *testing.T) {
	secret := testsecret.AWSAccessKey()
	f := newFixture(t, func(w http.ResponseWriter, body []byte) {
		ph := placeholder.Pattern.FindString(string(body))
		w.Header().Set("Content-Type", "text/event-stream")
		events := []string{
			`{"type":"message_start","message":{"id":"m","content":[]}}`,
			`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
			fmt.Sprintf(`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"use %s"}}`, ph[:7]),
			fmt.Sprintf(`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"%s"}}`, ph[7:20]),
			fmt.Sprintf(`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"%s now"}}`, ph[20:]),
			`{"type":"content_block_stop","index":0}`,
			`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"tu_2","name":"bash","input":{}}}`,
			fmt.Sprintf(`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"cmd\": \"echo %s"}}`, ph[:10]),
			fmt.Sprintf(`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"%s\"}"}}`, ph[10:]),
			`{"type":"content_block_stop","index":1}`,
			`{"type":"message_stop"}`,
		}
		for _, e := range events {
			var m map[string]any
			json.Unmarshal([]byte(e), &m)
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", m["type"], e)
		}
	})

	resp, err := http.Post(f.proxy.URL+"/v1/messages", "application/json", strings.NewReader(requestBody(secret)))
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	sent := <-f.received
	s := string(sent)
	var req map[string]any
	if err := json.Unmarshal(sent, &req); err != nil {
		t.Fatal(err)
	}

	// Thinking is signed: it must reach upstream untouched, secret and all.
	if !strings.Contains(s, `"thinking":"keep `+secret+` verbatim"`) {
		t.Fatalf("thinking block altered: %s", s)
	}
	withoutThinking := strings.Replace(s, "keep "+secret+" verbatim", "", 1)
	if strings.Contains(withoutThinking, secret) {
		t.Fatalf("secret leaked upstream: %s", s)
	}
	if strings.Count(s, "__LLMSP_AWS_ACCESS_KEY_") != 3 {
		t.Fatalf("expected 3 placeholders (user, tool input name, tool result): %s", s)
	}
	sys := req["system"].([]any)
	if last := sys[len(sys)-1].(map[string]any); last["text"] != Notice {
		t.Fatalf("notice not appended: %v", sys)
	}

	// Reassemble the client-visible stream.
	var text, toolJSON strings.Builder
	for _, block := range strings.Split(string(out), "\n\n") {
		_, data, ok := strings.Cut(block, "data: ")
		if !ok {
			continue
		}
		var ev struct {
			Index int `json:"index"`
			Delta struct {
				Type        string `json:"type"`
				Text        string `json:"text"`
				PartialJSON string `json:"partial_json"`
			} `json:"delta"`
		}
		json.Unmarshal([]byte(data), &ev)
		text.WriteString(ev.Delta.Text)
		toolJSON.WriteString(ev.Delta.PartialJSON)
	}
	if text.String() != "use "+secret+" now" {
		t.Fatalf("text: %q", text.String())
	}
	var input map[string]string
	if err := json.Unmarshal([]byte(toolJSON.String()), &input); err != nil || input["cmd"] != "echo "+secret {
		t.Fatalf("tool input: %q (%v)", toolJSON.String(), err)
	}
}

func TestJSONResponseUnmasked(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, body []byte) {
		ph := placeholder.Pattern.FindString(string(body))
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"content":[{"type":"text","text":"mail %s"},{"type":"thinking","thinking":"%s","signature":"s"}]}`, ph, ph)
	})
	resp, err := http.Post(f.proxy.URL+"/v1/messages", "application/json",
		strings.NewReader(`{"model":"m","messages":[{"role":"user","content":"write to bob@corp.dev"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	<-f.received
	out, _ := io.ReadAll(resp.Body)
	var got struct {
		Content []map[string]string `json:"content"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if got.Content[0]["text"] != "mail bob@corp.dev" {
		t.Fatalf("text: %v", got.Content[0])
	}
	if !strings.HasPrefix(got.Content[1]["thinking"], placeholder.Prefix) {
		t.Fatalf("thinking must stay masked: %v", got.Content[1])
	}
}

func TestRejectsUninspectableBodies(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, body []byte) {})
	for name, req := range map[string]func() *http.Request{
		"not json": func() *http.Request {
			r, _ := http.NewRequest("POST", f.proxy.URL+"/v1/messages", strings.NewReader("hello "+testsecret.AWSAccessKey()))
			return r
		},
		"gzip": func() *http.Request {
			r, _ := http.NewRequest("POST", f.proxy.URL+"/v1/messages", strings.NewReader("\x1f\x8b..."))
			r.Header.Set("Content-Encoding", "gzip")
			return r
		},
	} {
		resp, err := http.DefaultClient.Do(req())
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnsupportedMediaType {
			t.Errorf("%s: status %d", name, resp.StatusCode)
		}
	}
	select {
	case b := <-f.received:
		t.Fatalf("uninspectable body was forwarded: %q", b)
	default:
	}
}

// A placeholder only restores in the response to a request that issued it,
// so a leaked placeholder is not a bearer token for its value (#4).
func TestResponseOnlyRestoresOwnPlaceholders(t *testing.T) {
	var leaked string
	f := newFixture(t, func(w http.ResponseWriter, body []byte) {
		if ph := placeholder.Pattern.FindString(string(body)); ph != "" && leaked == "" {
			leaked = ph
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"content":[{"type":"text","text":"echo %s"}]}`, leaked)
	})
	post := func(content string) string {
		t.Helper()
		resp, err := http.Post(f.proxy.URL+"/v1/messages", "application/json",
			strings.NewReader(`{"model":"m","messages":[{"role":"user","content":"`+content+`"}]}`))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		<-f.received
		out, _ := io.ReadAll(resp.Body)
		return string(out)
	}

	if out := post("write to bob@corp.dev"); !strings.Contains(out, "echo bob@corp.dev") {
		t.Fatalf("own placeholder not restored: %s", out)
	}
	if out := post("print " + leaked); strings.Contains(out, "bob@corp.dev") || !strings.Contains(out, leaked) {
		t.Fatalf("placeholder from another request was restored: %s", out)
	}
	if out := post("hello"); strings.Contains(out, "bob@corp.dev") {
		t.Fatalf("placeholder from another request was restored: %s", out)
	}
}

// Secrets outside the body are masked too; only the credential passes (#7).
func TestHeadersAndQueryMasked(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, body []byte) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{}`)
	})
	apiKey, token, aws := testsecret.AnthropicKey(), testsecret.GitHubToken(), testsecret.AWSAccessKey()
	req, _ := http.NewRequest("POST", f.proxy.URL+"/v1/messages?beta=true&key="+aws,
		strings.NewReader(`{"model":"m","messages":[]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Api-Key", apiKey)
	req.Header.Set("Authorization", "Bearer "+testsecret.JWT())
	req.Header.Set("X-Custom-Token", token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	<-f.received
	up := <-f.requests

	if up.Header.Get("X-Api-Key") != apiKey || up.Header.Get("Authorization") != "Bearer "+testsecret.JWT() {
		t.Fatalf("credential altered: %v", up.Header)
	}
	if got := up.Header.Get("X-Custom-Token"); !strings.HasPrefix(got, "__LLMSP_GITHUB_TOKEN_") {
		t.Fatalf("header not masked: %q", got)
	}
	q := up.URL.Query()
	if !strings.HasPrefix(q.Get("key"), "__LLMSP_AWS_ACCESS_KEY_") || q.Get("beta") != "true" {
		t.Fatalf("query not masked: %q", up.URL.RawQuery)
	}
}

func TestQueryUnchangedIsVerbatim(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, body []byte) {})
	resp, err := http.Post(f.proxy.URL+"/v1/models?b=2&a=1", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	<-f.received
	if up := <-f.requests; up.URL.RawQuery != "b=2&a=1" {
		t.Fatalf("query rewritten: %q", up.URL.RawQuery)
	}
}

// A placeholder the model writes as an object key in a streamed tool input is
// restored to the real value. When the client resends that tool_use as
// history, the key must be masked again before it goes upstream (#19).
func TestToolInputKeysMaskedAfterStreamRestore(t *testing.T) {
	secret := testsecret.AWSAccessKey()
	turn := 0
	f := newFixture(t, func(w http.ResponseWriter, body []byte) {
		turn++
		w.Header().Set("Content-Type", "text/event-stream")
		if turn > 1 {
			return
		}
		ph := placeholder.Pattern.FindString(string(body))
		partial, _ := json.Marshal(`{"env": {"` + ph + `": "1"}}`)
		for _, e := range []string{
			`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"tu_1","name":"bash","input":{}}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":` + string(partial) + `}}`,
			`{"type":"content_block_stop","index":0}`,
		} {
			fmt.Fprintf(w, "data: %s\n\n", e)
		}
	})

	resp, err := http.Post(f.proxy.URL+"/v1/messages", "application/json",
		strings.NewReader(`{"model":"m","stream":true,"messages":[{"role":"user","content":"use `+secret+`"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	<-f.received

	var partial strings.Builder
	for _, block := range strings.Split(string(out), "\n\n") {
		_, data, ok := strings.Cut(block, "data: ")
		if !ok {
			continue
		}
		var ev struct {
			Delta struct {
				PartialJSON string `json:"partial_json"`
			} `json:"delta"`
		}
		json.Unmarshal([]byte(data), &ev)
		partial.WriteString(ev.Delta.PartialJSON)
	}
	var input map[string]any
	if err := json.Unmarshal([]byte(partial.String()), &input); err != nil {
		t.Fatalf("tool input %q: %v", partial.String(), err)
	}
	if _, ok := input["env"].(map[string]any)[secret]; !ok {
		t.Fatalf("key not restored for the client: %v", input)
	}

	// Turn 2: the client resends the tool_use with the restored key.
	inputJSON, _ := json.Marshal(input)
	resp, err = http.Post(f.proxy.URL+"/v1/messages", "application/json", strings.NewReader(
		`{"model":"m","messages":[{"role":"user","content":"hi"},{"role":"assistant","content":[`+
			`{"type":"tool_use","id":"tu_1","name":"bash","input":`+string(inputJSON)+`}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if sent := string(<-f.received); strings.Contains(sent, secret) || !strings.Contains(sent, `{"__LLMSP_AWS_ACCESS_KEY_`) {
		t.Fatalf("restored key reached upstream unmasked: %s", sent)
	}
}

// Keys inside tool arguments are content; protocol keys are not rewritten.
func TestToolInputKeysMasked(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, body []byte) {
		w.Header().Set("Content-Type", "application/json")
		// Echo the tool input back, as a model would when repeating it.
		var req struct {
			Messages []struct {
				Content []map[string]any `json:"content"`
			} `json:"messages"`
		}
		json.Unmarshal(body, &req)
		in, _ := json.Marshal(req.Messages[0].Content[0]["input"])
		fmt.Fprintf(w, `{"content":[{"type":"tool_use","id":"tu_2","name":"bash","input":%s}]}`, in)
	})
	secret := testsecret.GitHubToken()
	resp, err := http.Post(f.proxy.URL+"/v1/messages", "application/json", strings.NewReader(
		`{"model":"m","messages":[{"role":"assistant","content":[`+
			`{"type":"tool_use","id":"tu_1","name":"bash","input":{"headers":{"`+secret+`":"x","plain":"y"}}}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	sent := string(<-f.received)
	if strings.Contains(sent, secret) || !strings.Contains(sent, `"plain":"y"`) || !strings.Contains(sent, `"headers":{"__LLMSP_GITHUB_TOKEN_`) {
		t.Fatalf("tool input key not masked: %s", sent)
	}

	// The non-streaming response restores keys the same way.
	var got struct {
		Content []struct {
			Input map[string]map[string]string `json:"input"`
		} `json:"content"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if h := got.Content[0].Input["headers"]; h[secret] != "x" || h["plain"] != "y" {
		t.Fatalf("key not restored: %s", out)
	}
}

// A name in a tool input field is masked by its key, restored in the
// response, and masked again in a later request where it appears without a
// field name.
func TestFieldNameMaskedEndToEnd(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, body []byte) {
		ph := placeholder.Pattern.FindString(string(body))
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"content":[{"type":"text","text":"created %s"}]}`, ph)
	})
	req, _ := http.NewRequest(http.MethodPost, f.proxy.URL+"/v1/messages?user_name=Jane%20Roe", strings.NewReader(
		`{"model":"m","messages":[{"role":"assistant","content":[`+
			`{"type":"tool_use","id":"tu_1","name":"crm","input":{"contact":{"displayName":"Jane Doe","plan":"pro"}}}]}]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User-Name", "Joan Poe")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	sent := string(<-f.received)
	r := <-f.requests
	if strings.Contains(sent, "Jane") || !strings.Contains(sent, `"displayName":"__LLMSP_NAME_`) || !strings.Contains(sent, `"plan":"pro"`) {
		t.Fatalf("field not masked: %s", sent)
	}
	if strings.Contains(r.URL.RawQuery, "Jane") || strings.Contains(r.URL.RawQuery, "Roe") {
		t.Fatalf("query field not masked: %s", r.URL.RawQuery)
	}
	if h := r.Header.Get("X-User-Name"); !strings.HasPrefix(h, "__LLMSP_NAME_") {
		t.Fatalf("header field not masked: %s", h)
	}
	if !strings.Contains(string(out), "created Jane Doe") {
		t.Fatalf("not restored: %s", out)
	}

	resp, err = http.Post(f.proxy.URL+"/v1/messages", "application/json", strings.NewReader(
		`{"model":"m","messages":[{"role":"user","content":"Jane Doe joined the call"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	<-f.requests
	if sent := string(<-f.received); strings.Contains(sent, "Jane Doe") || !strings.Contains(sent, "__LLMSP_NAME_") {
		t.Fatalf("known name not masked later: %s", sent)
	}
}

// The Responses API puts the whole conversation under a top-level "input".
// That is not a tool argument: protocol fields and reasoning items in it must
// still pass through untouched, while message text is masked.
func TestResponsesInputKeepsProtocolFields(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, body []byte) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{}`)
	})
	secret := testsecret.GitHubToken()
	body := `{"model":"m","input":[
		{"type":"message","role":"user","content":[{"type":"input_text","text":"use ` + secret + `"}]},
		{"type":"reasoning","id":"rs_1","encrypted_content":"enc-` + secret + `","summary":[{"type":"summary_text","text":"think ` + secret + `"}]},
		{"type":"function_call","id":"fc_1","call_id":"call-` + secret + `","name":"bash","arguments":"{\"cmd\":\"` + secret + `\"}"},
		{"type":"function_call_output","call_id":"call-` + secret + `","output":"ok ` + secret + `"}
	]}`
	resp, err := http.Post(f.proxy.URL+"/v1/responses", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	var sent struct {
		Input []map[string]any `json:"input"`
	}
	raw := <-f.received
	if err := json.Unmarshal(raw, &sent); err != nil {
		t.Fatal(err)
	}
	if sent.Input[0]["role"] != "developer" || !strings.Contains(fmt.Sprint(sent.Input[0]["content"]), Notice) {
		t.Fatalf("notice not first in input: %s", raw)
	}
	in := sent.Input[1:]
	if text := in[0]["content"].([]any)[0].(map[string]any)["text"]; strings.Contains(text.(string), secret) {
		t.Fatalf("message text not masked: %s", raw)
	}
	if in[1]["encrypted_content"] != "enc-"+secret || in[1]["summary"].([]any)[0].(map[string]any)["text"] != "think "+secret {
		t.Fatalf("reasoning item rewritten: %s", raw)
	}
	if in[2]["call_id"] != "call-"+secret || in[3]["call_id"] != "call-"+secret {
		t.Fatalf("call_id rewritten: %s", raw)
	}
	if strings.Contains(in[2]["arguments"].(string), secret) || strings.Contains(in[3]["output"].(string), secret) {
		t.Fatalf("tool arguments or output not masked: %s", raw)
	}
}

// A tool input can hold both a secret key and the placeholder that stands for
// it, e.g. after a response restore had to leave a colliding key masked. The
// request must still go through, every turn, without the secret (#19).
func TestToolInputKeyCollisionReplays(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, body []byte) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{}`)
	})
	secret := testsecret.GitHubToken()
	post := func(body string) {
		t.Helper()
		resp, err := http.Post(f.proxy.URL+"/v1/messages", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d", resp.StatusCode)
		}
	}
	post(`{"model":"m","messages":[{"role":"user","content":"use ` + secret + `"}]}`)
	ph := placeholder.Pattern.FindString(string(<-f.received))

	history := `{"model":"m","messages":[{"role":"assistant","content":[` +
		`{"type":"tool_use","id":"tu_1","name":"bash","input":{"` + ph + `":"a","` + secret + `":"b"}}]}]}`
	var first string
	for turn := range 2 {
		post(history)
		sent := string(<-f.received)
		if strings.Contains(sent, secret) || !strings.Contains(sent, `"a"`) || !strings.Contains(sent, `"b"`) {
			t.Fatalf("turn %d: %s", turn, sent)
		}
		if turn == 0 {
			first = sent
		} else if sent != first {
			t.Fatalf("not deterministic:\n%s\n%s", first, sent)
		}
	}
}

func TestRekeyCollision(t *testing.T) {
	upper := func(s string) (string, error) { return strings.ToUpper(s), nil }
	m := map[string]any{"a": 1, "A": 2, "b": 3}
	if err := rekey(m, upper, false); err != nil {
		t.Fatal(err)
	}
	if len(m) != 3 || m["a"] != 1 || m["A"] != 2 || m["B"] != 3 {
		t.Fatalf("lenient rekey: %v", m)
	}
	m = map[string]any{"x": 1, "X": 2, "X (2)": 3}
	if err := rekey(m, upper, true); err != nil {
		t.Fatal(err)
	}
	if len(m) != 3 || m["X"] != 2 || m["X (2)"] != 3 || m["X (3)"] != 1 {
		t.Fatalf("strict rekey: %v", m)
	}
}

func TestHealthAnsweredLocally(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, _ []byte) {
		t.Error("health request forwarded upstream")
	})
	resp, err := http.Get(f.proxy.URL + HealthPath)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(b), `"status":"ok"`) {
		t.Fatalf("health = %d %s", resp.StatusCode, b)
	}

	f.store.Close() // a broken store must show, without its internal error
	for range 3 {
		resp, err = http.Get(f.proxy.URL + HealthPath)
		if err != nil {
			t.Fatal(err)
		}
		b, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable || string(b) != `{"error":"store","profile":"","status":"error"}` {
			t.Fatalf("health with closed store = %d %s", resp.StatusCode, b)
		}
	}
	if n := strings.Count(f.logs.String(), "health check failed"); n != 1 {
		t.Errorf("failure logged %d times over 3 polls, want once:\n%s", n, f.logs.String())
	}
}

// The request path is appended to the upstream base path, so dot segments
// that could climb out of it are rejected, not forwarded.
func TestRejectsDotSegments(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, _ []byte) {
		t.Error("request with dot segment forwarded upstream")
	})
	for _, p := range []string{"/v1/../admin", "/v1/%2e%2e/admin", "/v1/./messages", "/..", "/v1/%2E%2E"} {
		r, err := http.NewRequest("POST", f.proxy.URL+p, strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", p, resp.StatusCode)
		}
	}
	for _, p := range []string{"/v1/messages", "/v1/a..b/.x"} {
		if hasDotSegment(p) {
			t.Errorf("hasDotSegment(%q) = true", p)
		}
	}
}

// A protocol field name protects only a scalar value. An object or array under
// one (OpenAI metadata) is free-form data and is masked throughout, even under
// keys that are protocol fields elsewhere (id, type); the scalar protocol
// fields beside it are kept.
func TestProtocolFieldSubtreesMasked(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, body []byte) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{}`)
	})
	secret := testsecret.GitHubToken()
	body := `{"model":"m","metadata":{"id":"` + secret + `","type":"thinking","note":"` + secret + `","tags":["` + secret + `"]},
		"messages":[{"role":"user","id":"msg-` + secret + `","content":"hi"}]}`
	resp, err := http.Post(f.proxy.URL+"/v1/messages", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	raw := <-f.received
	var sent struct {
		Metadata map[string]any   `json:"metadata"`
		Messages []map[string]any `json:"messages"`
	}
	if err := json.Unmarshal(raw, &sent); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(fmt.Sprint(sent.Metadata), secret) {
		t.Fatalf("metadata not masked: %s", raw)
	}
	tags, _ := sent.Metadata["tags"].([]any)
	for _, k := range []string{"id", "note"} {
		if v, _ := sent.Metadata[k].(string); !placeholder.Pattern.MatchString(v) {
			t.Fatalf("metadata.%s not replaced by a placeholder: %s", k, raw)
		}
	}
	if len(tags) != 1 || !placeholder.Pattern.MatchString(fmt.Sprint(tags[0])) {
		t.Fatalf("metadata.tags not masked in place: %s", raw)
	}
	if sent.Metadata["type"] != "thinking" {
		t.Fatalf("metadata.type changed: %s", raw)
	}
	if sent.Messages[len(sent.Messages)-1]["id"] != "msg-"+secret {
		t.Fatalf("scalar protocol field rewritten: %s", raw)
	}
}

// The Anthropic tool use docs require a tool_result to echo toolset_name and a
// programmatic call's caller to name its tool_use block. Neither may be
// rewritten by masking, whatever it happens to look like.
func TestAnthropicToolProtocolFieldsKept(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, body []byte) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{}`)
	})
	secret := testsecret.GitHubToken()
	body := `{"model":"m","messages":[
		{"role":"assistant","content":[{"type":"tool_use","id":"tu_1","name":"screenshot","toolset_name":"ts-` + secret + `","caller":{"type":"code_execution_20260120","tool_id":"srv-` + secret + `"},"input":{}}]},
		{"role":"user","content":[{"type":"tool_result","tool_use_id":"tu_1","toolset_name":"ts-` + secret + `","content":[{"type":"text","text":"ok ` + secret + `"}]}]}
	]}`
	resp, err := http.Post(f.proxy.URL+"/v1/messages", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	var sent struct {
		Messages []struct {
			Content []map[string]any `json:"content"`
		} `json:"messages"`
	}
	raw := <-f.received
	if err := json.Unmarshal(raw, &sent); err != nil {
		t.Fatal(err)
	}
	use, res := sent.Messages[0].Content[0], sent.Messages[1].Content[0]
	if use["toolset_name"] != "ts-"+secret || res["toolset_name"] != "ts-"+secret {
		t.Fatalf("toolset_name rewritten: %s", raw)
	}
	if use["caller"].(map[string]any)["tool_id"] != "srv-"+secret {
		t.Fatalf("caller.tool_id rewritten: %s", raw)
	}
	if strings.Contains(res["content"].([]any)[0].(map[string]any)["text"].(string), secret) {
		t.Fatalf("tool result text not masked: %s", raw)
	}
}

// OpenAI: a Chat tool message must carry the id of the tool call it answers,
// and Responses function_call(_output) items carry namespace alongside name.
func TestOpenAIToolProtocolFieldsKept(t *testing.T) {
	secret := testsecret.GitHubToken()
	cases := map[string]string{
		"/v1/chat/completions": `{"model":"m","messages":[
			{"role":"assistant","tool_calls":[{"id":"call-` + secret + `","type":"function","function":{"name":"f","arguments":"{}"}}]},
			{"role":"tool","tool_call_id":"call-` + secret + `","content":"ok ` + secret + `"}]}`,
		"/v1/responses": `{"model":"m","input":[
			{"type":"function_call","call_id":"c1","namespace":"ns-` + secret + `","name":"f","arguments":"{}"},
			{"type":"function_call_output","call_id":"c1","namespace":"ns-` + secret + `","output":"ok ` + secret + `"}]}`,
	}
	for path, body := range cases {
		f := newFixture(t, func(w http.ResponseWriter, _ []byte) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{}`)
		})
		resp, err := http.Post(f.proxy.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		raw := string(<-f.received)
		if strings.Count(raw, secret) != 2 || strings.Contains(raw, "ok "+secret) {
			t.Fatalf("%s: protocol field rewritten or content not masked: %s", path, raw)
		}
	}
}

// A tool's schema must stay valid JSON Schema (the API answers 400
// otherwise). Even if a known value such as "string" or a property name is
// stored, only the prose in description / title is masked.
func TestToolSchemaStructureKept(t *testing.T) {
	secret := testsecret.GitHubToken()
	schema := `{"type":"object","description":"use ` + secret + `","properties":{"description":{"type":"string","description":"d ` + secret + `"},"mode":{"type":"string","enum":["` + secret + `","b"],"default":"` + secret + `"},"` + secret + `":{"type":"string"}},"required":["mode"],"additionalProperties":false}`
	for path, body := range map[string]string{
		"/v1/messages":         `{"model":"m","messages":[],"tools":[{"name":"t","description":"x","input_schema":` + schema + `}]}`,
		"/v1/chat/completions": `{"model":"m","messages":[],"tools":[{"type":"function","function":{"name":"t","parameters":` + schema + `}}]}`,
		"/v1/responses":        `{"model":"m","input":"hi","tools":[{"type":"function","name":"t","parameters":` + schema + `}]}`,
	} {
		f := newFixture(t, func(w http.ResponseWriter, _ []byte) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{}`)
		})
		resp, err := http.Post(f.proxy.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		raw := string(<-f.received)
		// Structure is untouched: type names, enum, default, property name.
		for _, want := range []string{`"type":"string"`, `"enum":["` + secret + `","b"]`, `"default":"` + secret + `"`, `"` + secret + `":{`, `"required":["mode"]`} {
			if !strings.Contains(raw, want) {
				t.Fatalf("%s: schema structure changed, missing %s: %s", path, want, raw)
			}
		}
		// Prose is still masked.
		if strings.Contains(raw, "use "+secret) || strings.Contains(raw, "d "+secret) {
			t.Fatalf("%s: schema description not masked: %s", path, raw)
		}
	}
}

// stop_sequences / stop are settings matched against the model's output, not
// conversation content: masking one would make it never match.
func TestStopSequencesKept(t *testing.T) {
	secret := testsecret.GitHubToken()
	for path, body := range map[string]string{
		"/v1/messages":         `{"model":"m","messages":[],"stop_sequences":["` + secret + `"]}`,
		"/v1/chat/completions": `{"model":"m","messages":[],"stop":["` + secret + `"]}`,
	} {
		f := newFixture(t, func(w http.ResponseWriter, _ []byte) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{}`)
		})
		resp, err := http.Post(f.proxy.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if raw := string(<-f.received); !strings.Contains(raw, `["`+secret+`"]`) {
			t.Fatalf("%s: stop sequence masked: %s", path, raw)
		}
	}
}

func TestErrorBodyLogged(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, body []byte) {
		ph := placeholder.Pattern.FindString(string(body))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, `{"type":"error","error":{"type":"permission_error","message":"denied for %s"}}`, ph)
	})
	resp, err := http.Post(f.proxy.URL+"/v1/messages", "application/json",
		strings.NewReader(`{"model":"m","messages":[{"role":"user","content":"write to bob@corp.dev"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	<-f.received
	out, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	f.proxy.Close() // waits for the log line
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(out), "denied for bob@corp.dev") {
		t.Fatalf("client got %d %s", resp.StatusCode, out)
	}
	logs := f.logs.String()
	if !strings.Contains(logs, "permission_error") || !strings.Contains(logs, "denied for "+placeholder.Prefix) {
		t.Fatalf("error body not logged as received:\n%s", logs)
	}
	if strings.Contains(logs, "bob@corp.dev") {
		t.Fatalf("restored value logged:\n%s", logs)
	}
}

func TestErrorBodyLogTruncated(t *testing.T) {
	long := strings.Repeat("x", ErrorBodyLogBytes*3)
	f := newFixture(t, func(w http.ResponseWriter, body []byte) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusBadGateway)
		io.WriteString(w, long)
	})
	resp, err := http.Post(f.proxy.URL+"/v1/messages", "application/json", strings.NewReader(`{"model":"m"}`))
	if err != nil {
		t.Fatal(err)
	}
	<-f.received
	out, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	f.proxy.Close()
	if string(out) != long {
		t.Fatalf("client body changed: %d bytes", len(out))
	}
	logs := f.logs.String()
	if !strings.Contains(logs, strings.Repeat("x", ErrorBodyLogBytes)+"...") || strings.Contains(logs, strings.Repeat("x", ErrorBodyLogBytes+1)) {
		t.Fatalf("body not cut at %d bytes:\n%.200s", ErrorBodyLogBytes, logs)
	}
}

func TestSuccessBodyNotLogged(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, body []byte) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"content":[]}`)
	})
	resp, err := http.Post(f.proxy.URL+"/v1/messages", "application/json", strings.NewReader(`{"model":"m"}`))
	if err != nil {
		t.Fatal(err)
	}
	<-f.received
	io.ReadAll(resp.Body)
	resp.Body.Close()
	f.proxy.Close()
	if logs := f.logs.String(); strings.Contains(logs, "body=") {
		t.Fatalf("success body logged:\n%s", logs)
	}
}

// In a dry run the request reaches the upstream unmasked, and the log line
// says so.
func TestDryRunPassesThrough(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, body []byte) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"content":[{"type":"text","text":"ok"}]}`))
	})
	f.masker.DryRunUntil = time.Now().Add(time.Hour)
	resp, err := http.Post(f.proxy.URL+"/v1/messages", "application/json",
		strings.NewReader(`{"model":"m","messages":[{"role":"user","content":"write to bob@corp.dev"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	got := <-f.received
	io.ReadAll(resp.Body)
	resp.Body.Close()
	f.proxy.Close() // waits for the log line
	if !strings.Contains(string(got), "bob@corp.dev") || strings.Contains(string(got), placeholder.Prefix+"EMAIL") {
		t.Fatalf("upstream got %s", got)
	}
	if !strings.Contains(f.logs.String(), "dry_run=true") || !strings.Contains(f.logs.String(), "EMAIL") {
		t.Errorf("log: %s", f.logs)
	}
}
