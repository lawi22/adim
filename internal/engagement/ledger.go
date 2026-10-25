package engagement

import (
	"context"
	"errors"
	"fmt"

	"github.com/lawi22/adim/internal/proxyapi"
)

// ProxyLedger serves the proxy socket from this service.
func (s *Service) ProxyLedger() proxyapi.Ledger { return ledger{s} }

type ledger struct{ svc *Service }

func (l ledger) Authorize(ctx context.Context, req proxyapi.AuthorizeRequest) (*proxyapi.Grant, error) {
	cr := CallRequest{TokenHash: req.TokenHash, Model: req.Model, PolicyError: req.PolicyError}
	for _, d := range req.Denials {
		cr.Denials = append(cr.Denials, AgentDenial(d))
	}
	g, err := l.svc.AuthorizeCall(ctx, cr)
	if err != nil {
		return nil, ledgerErr(err)
	}
	return &proxyapi.Grant{Engagement: g.Engagement, Worker: g.Worker, Model: g.Model, Remaining: g.Remaining}, nil
}

func (l ledger) Record(ctx context.Context, req proxyapi.RecordRequest) (*proxyapi.RecordResult, error) {
	res, err := l.svc.RecordCall(ctx, CallUsage{
		TokenHash: req.TokenHash, Model: req.Model, Status: req.Status,
		InputTokens: req.InputTokens, OutputTokens: req.OutputTokens,
		CacheCreationTokens: req.CacheCreationTokens, CacheReadTokens: req.CacheReadTokens,
		ToolCalls: req.ToolCalls, StopReason: req.StopReason, DurationMS: req.DurationMS, Error: req.Error,
	})
	if err != nil {
		return nil, ledgerErr(err)
	}
	return &proxyapi.RecordResult{Used: res.Used, Budget: res.Budget, Remaining: res.Remaining, Suspended: res.Suspended}, nil
}

// ledgerErr maps service errors to the ones the proxy API understands.
func ledgerErr(err error) error {
	switch {
	case errors.Is(err, ErrUnknownToken):
		return fmt.Errorf("%w: %w", proxyapi.ErrUnknownToken, err)
	case errors.Is(err, ErrDenied):
		return fmt.Errorf("%w: %w", proxyapi.ErrDenied, err)
	case errors.Is(err, ErrInvalid):
		return fmt.Errorf("%w: %w", proxyapi.ErrInvalid, err)
	}
	return err
}
