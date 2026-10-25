// Package audit implements Adim's append-only, hash-chained audit log.
//
// The log is JSONL: one entry per line, each line the RFC 8785 canonical
// JSON of the entry. An entry's hash is the SHA-256 of its prev hash
// followed by the canonical JSON of the entry without its hash field, so
// changing, deleting, inserting or reordering any line breaks the chain.
// Removing entries from the end leaves a valid shorter chain; only an
// anchored head hash (M8) can detect that.
//
// Events about specific workers name them in data, as "worker" (a string)
// or "workers" (a list). Worker actors are "worker:<engagement>/<name>".
package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/lawi22/adim/internal/canonjson"
	"github.com/lawi22/adim/internal/ids"
)

// Genesis is the prev hash of the first entry.
var Genesis = strings.Repeat("0", 64)

// MaxEntrySize is the longest line, in bytes, an entry may occupy.
const MaxEntrySize = 1 << 20

// Events are the event names an entry may carry.
var Events = []string{
	"engagement.created", "brief.set", "proposal.submitted",
	"manifest.approved", "manifest.denied", "worker.provisioned",
	"access.denied", "amendment.submitted", "amendment.approved",
	"worker.suspended", "worker.resumed", "worker.terminated",
	"model.call", "check.result", "report.submitted",
	"iteration.rejected", "engagement.promoted", "engagement.closed",
	"anchor.published",
	// Not in PLAN.md's list; they log the two state transitions that no
	// other event marks.
	"engagement.started",   // approved -> running, once every worker is provisioned
	"engagement.in_review", // running -> in_review, once no worker is left running
	"amendment.denied",     // the PO refused an amendment; nothing changes
	"inputs.snapshot",      // a worker's inputs were copied from another's workspace
	"pm.approved",          // the PO approved the PM's manifest; the PM may start
}

// Fixed actors; see ValidActor for the per-agent forms.
const (
	ActorPO     = "po"
	ActorBroker = "broker"
	ActorProxy  = "proxy"
)

// Entry is one line of the audit log.
type Entry struct {
	Seq        uint64          `json:"seq"`
	TS         string          `json:"ts"`
	Engagement string          `json:"engagement,omitempty"`
	Actor      string          `json:"actor"`
	Event      string          `json:"event"`
	Data       json.RawMessage `json:"data"`
	Prev       string          `json:"prev"`
	Hash       string          `json:"hash,omitempty"`
}

// PMActor returns the actor name for the PM of engagement.
func PMActor(engagement string) string { return "pm:" + engagement }

// WorkerActor returns the actor name for worker in engagement.
func WorkerActor(engagement, worker string) string {
	return "worker:" + engagement + "/" + worker
}

// checkFields validates everything about e except the chain.
func checkFields(e *Entry) error {
	if e.Engagement != "" && !ids.ValidEngagement(e.Engagement) {
		return fmt.Errorf("engagement %q is invalid: want %s", e.Engagement, ids.EngagementSyntax)
	}
	if err := checkActor(e.Actor, e.Engagement); err != nil {
		return err
	}
	if !slices.Contains(Events, e.Event) {
		return fmt.Errorf("unknown event %q", e.Event)
	}
	if len(e.Data) == 0 || e.Data[0] != '{' {
		return fmt.Errorf("data must be a JSON object")
	}
	return nil
}

// checkActor accepts po, broker and proxy, and the PM and worker actors
// of the entry's own engagement.
func checkActor(actor, engagement string) error {
	switch actor {
	case ActorPO, ActorBroker, ActorProxy:
		return nil
	}
	if eng, ok := strings.CutPrefix(actor, "pm:"); ok {
		if !ids.ValidEngagement(eng) || eng != engagement {
			return fmt.Errorf("actor %q does not belong to engagement %q", actor, engagement)
		}
		return nil
	}
	if rest, ok := strings.CutPrefix(actor, "worker:"); ok {
		eng, worker, found := strings.Cut(rest, "/")
		if !found || !ids.ValidEngagement(eng) || !ids.ValidWorker(worker) || eng != engagement {
			return fmt.Errorf("actor %q does not belong to engagement %q", actor, engagement)
		}
		return nil
	}
	return fmt.Errorf("unknown actor %q", actor)
}

// computeHash returns the hash of e: SHA-256 of e.Prev followed by the
// canonical JSON of e without its hash field.
func computeHash(e Entry) (string, error) {
	e.Hash = ""
	c, err := canonjson.Marshal(e)
	if err != nil {
		return "", fmt.Errorf("canonicalize entry: %w", err)
	}
	h := sha256.New()
	h.Write([]byte(e.Prev))
	h.Write(c)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Workers returns the workers e is about: the worker actor, plus any
// named in data as "worker" or "workers".
func (e *Entry) Workers() []string {
	var out []string
	if rest, ok := strings.CutPrefix(e.Actor, "worker:"); ok {
		if _, w, found := strings.Cut(rest, "/"); found {
			out = append(out, w)
		}
	}
	var d struct {
		Worker  any `json:"worker"`
		Workers any `json:"workers"`
	}
	if json.Unmarshal(e.Data, &d) == nil {
		if w, ok := d.Worker.(string); ok {
			out = append(out, w)
		}
		if ws, ok := d.Workers.([]any); ok {
			for _, w := range ws {
				if s, ok := w.(string); ok {
					out = append(out, s)
				}
			}
		}
	}
	return out
}
