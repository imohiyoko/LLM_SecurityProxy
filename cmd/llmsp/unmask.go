package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/imohiyoko/LLM_SecurityProxy/internal/store"
	"github.com/imohiyoko/LLM_SecurityProxy/internal/unmask"
)

// unmaskResolver restores stored values, except credentials unless asked,
// and counts what it left as it was.
type unmaskResolver struct {
	byID     map[string]store.Record
	view     maskedView
	withheld int // credentials left masked
	unknown  int // placeholders not in the store
}

func (r *unmaskResolver) Resolve(id string) (string, bool) {
	rec, ok := r.byID[id]
	if !ok {
		r.unknown++
		return "", false
	}
	if !r.view.showSecrets && r.view.secret(rec) {
		r.withheld++
		return "", false
	}
	return rec.Value, true
}

func unmaskCmd(args []string) error {
	return unmaskText(args, os.Stdin, os.Stdout, os.Stderr)
}

// unmaskText copies text from FILE (or in) to out with every stored
// placeholder replaced by its value, and reports the counts to msg.
func unmaskText(args []string, in io.Reader, out, msg io.Writer) error {
	var showSecrets bool
	e, err := load("unmask", args, func(fs *flag.FlagSet) {
		fs.BoolVar(&showSecrets, "show-secrets", false, "also restore values of credential rules")
	})
	if err != nil {
		return err
	}
	if e.flags.NArg() > 1 {
		return errors.New("usage: llmsp unmask [-show-secrets] [FILE]")
	}
	if f := e.flags.Arg(0); f != "" && f != "-" {
		fh, err := os.Open(f)
		if err != nil {
			return err
		}
		defer fh.Close()
		in = fh
	}
	b, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	st, err := openStoreForReading(e.cfg.DataDir)
	if err != nil {
		return err
	}
	defer st.Close()
	recs, err := st.Records()
	if err != nil {
		return err
	}
	r := &unmaskResolver{byID: make(map[string]store.Record, len(recs)), view: newMaskedView(e.catalog, true, showSecrets, recs)}
	for _, rec := range recs {
		r.byID[rec.ID] = rec
	}
	text, n := unmask.Replace(string(b), r, unmask.Identity)
	if _, err := io.WriteString(out, text); err != nil {
		return err
	}
	fmt.Fprintf(msg, "llmsp: restored %d", n)
	if r.withheld > 0 {
		fmt.Fprintf(msg, ", kept %d credential(s) masked (-show-secrets to restore)", r.withheld)
	}
	if r.unknown > 0 {
		fmt.Fprintf(msg, ", %d not in the store", r.unknown)
	}
	fmt.Fprintln(msg)
	return nil
}
