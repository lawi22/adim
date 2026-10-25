package engagement

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"github.com/lawi22/adim/internal/audit"
)

// Report limits.
const (
	MaxReportSummary = 4000 // runes
	MaxClaims        = 50
	MaxClaimLen      = 1000 // runes
	MaxCites         = 20
)

// Claim flags, set by the broker when it resolves a report.
const (
	FlagUncited    = "uncited"
	FlagUnresolved = "unresolved citation"
)

// ReportInput is a report as the PM submits it.
type ReportInput struct {
	Summary string
	Claims  []ClaimInput
}

// ClaimInput is one claim and the audit sequence numbers it cites.
type ClaimInput struct {
	Text  string
	Cites []uint64
}

// ReportRecord is a report with every citation resolved by the broker.
// The text is the PM's, so it is tainted; the citations are not.
type ReportRecord struct {
	Iteration  int           `json:"iteration"`
	Summary    string        `json:"summary"`
	Claims     []ReportClaim `json:"claims"`
	Uncited    int           `json:"uncited"`
	Unresolved int           `json:"unresolved"`
}

// ReportClaim is one claim, its resolved citations and its flag.
type ReportClaim struct {
	Text  string     `json:"text"`
	Cites []Citation `json:"cites"`
	Flag  string     `json:"flag,omitempty"`
}

// Citation is one cited audit entry, as the audit log has it.
type Citation struct {
	Seq      uint64 `json:"seq"`
	Resolved bool   `json:"resolved"`
	Event    string `json:"event,omitempty"`
	Actor    string `json:"actor,omitempty"`
	Worker   string `json:"worker,omitempty"`
}

func (s *Service) reportPath(id string, iteration int) string {
	return filepath.Join(s.store.engagementDir(id), "report", strconv.Itoa(iteration)+".json")
}

func checkReportText(field, text string, limit int, multiline bool) error {
	if n := len([]rune(text)); n > limit {
		return fmt.Errorf("%w: %s is %d characters, limit is %d", ErrInvalid, field, n, limit)
	}
	for _, r := range text {
		if multiline && (r == '\n' || r == '\t') {
			continue
		}
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) {
			return fmt.Errorf("%w: %s contains control or format character %U", ErrInvalid, field, r)
		}
	}
	return nil
}

// SubmitReport records the PM's report on the current iteration, once its
// checks have finished. Every citation is resolved against this
// engagement's entries in the verified audit log; claims without a
// citation, or citing an entry that is not there, are flagged.
func (s *Service) SubmitReport(ctx context.Context, id, actor string, in ReportInput) (*ReportRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.store.load(id)
	if err != nil {
		return nil, err
	}
	if e.State != InReview || e.Review == nil || e.Review.State == ReviewChecking {
		return nil, fmt.Errorf("%w: %s is %s; the report is written in review, once the checks have finished", ErrState, id, e.State)
	}
	if e.Reported == e.Iteration {
		return nil, fmt.Errorf("%w: iteration %d already has a report", ErrState, e.Iteration)
	}
	if strings.TrimSpace(in.Summary) == "" {
		return nil, fmt.Errorf("%w: the report has no summary", ErrInvalid)
	}
	if err := checkReportText("summary", in.Summary, MaxReportSummary, true); err != nil {
		return nil, err
	}
	if len(in.Claims) == 0 || len(in.Claims) > MaxClaims {
		return nil, fmt.Errorf("%w: a report has 1 to %d claims, not %d", ErrInvalid, MaxClaims, len(in.Claims))
	}
	for i, c := range in.Claims {
		if strings.TrimSpace(c.Text) == "" {
			return nil, fmt.Errorf("%w: claim %d is empty", ErrInvalid, i+1)
		}
		if err := checkReportText(fmt.Sprintf("claim %d", i+1), c.Text, MaxClaimLen, false); err != nil {
			return nil, err
		}
		if len(c.Cites) > MaxCites {
			return nil, fmt.Errorf("%w: claim %d cites %d entries, limit is %d", ErrInvalid, i+1, len(c.Cites), MaxCites)
		}
	}

	cited := map[uint64]*Citation{}
	for _, c := range in.Claims {
		for _, seq := range c.Cites {
			cited[seq] = &Citation{Seq: seq}
		}
	}
	if _, err := audit.ReadFile(s.cfg.AuditPath, func(en audit.Entry) error {
		if c := cited[en.Seq]; c != nil && en.Engagement == id {
			c.Resolved, c.Event, c.Actor = true, en.Event, en.Actor
			var d struct {
				Worker string `json:"worker"`
			}
			if json.Unmarshal(en.Data, &d) == nil {
				c.Worker = d.Worker
			}
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("resolve citations: %w", err)
	}
	rec := &ReportRecord{Iteration: e.Iteration, Summary: in.Summary}
	for _, c := range in.Claims {
		rc := ReportClaim{Text: c.Text, Cites: []Citation{}}
		for _, seq := range c.Cites {
			rc.Cites = append(rc.Cites, *cited[seq])
			if !cited[seq].Resolved {
				rc.Flag = FlagUnresolved
			}
		}
		if len(c.Cites) == 0 {
			rc.Flag = FlagUncited
		}
		switch rc.Flag {
		case FlagUncited:
			rec.Uncited++
		case FlagUnresolved:
			rec.Unresolved++
		}
		rec.Claims = append(rec.Claims, rc)
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	if err := s.log(ctx, id, actor, "report.submitted", map[string]any{
		"iteration": e.Iteration, "claims": len(rec.Claims), "uncited": rec.Uncited, "unresolved": rec.Unresolved,
		"report_sha256": hex.EncodeToString(sum[:]),
	}); err != nil {
		return nil, err
	}
	if err := writeAtomic(s.reportPath(id, e.Iteration), b); err != nil {
		return nil, err
	}
	e.Reported = e.Iteration
	return rec, s.store.save(e)
}

// loadReport returns the PM's report on an iteration, or nil.
func (s *Service) loadReport(id string, iteration int) (*ReportRecord, error) {
	b, err := os.ReadFile(s.reportPath(id, iteration))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read report: %w", err)
	}
	var rec ReportRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, fmt.Errorf("read report: %w", err)
	}
	return &rec, nil
}
