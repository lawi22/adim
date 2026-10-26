package poapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/lawi22/adim/internal/engagement"
)

// Client calls the PO API.
type Client struct {
	base  string
	token string
	hc    *http.Client
}

// NewClient returns a client for the API at base, e.g. http://127.0.0.1:7300.
func NewClient(base, token string) *Client {
	return &Client{
		base:  strings.TrimSuffix(base, "/"),
		token: token,
		// Approval provisions containers, which can take a while.
		hc: &http.Client{Timeout: 10 * time.Minute},
	}
}

// APIError is a non-2xx response.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string { return e.Message }

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("adimd at %s: %w", c.base, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		var e ErrorResponse
		if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&e) != nil || e.Error == "" {
			e.Error = resp.Status
		}
		return &APIError{Status: resp.StatusCode, Message: e.Error}
	}
	if w, ok := out.(io.Writer); ok {
		if _, err := io.Copy(w, resp.Body); err != nil {
			return fmt.Errorf("read response: %w", err)
		}
		return nil
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

func enc(s string) string { return url.PathEscape(s) }

// Create starts an engagement on repo at commit.
func (c *Client) Create(ctx context.Context, repo, commit string) (*engagement.Engagement, error) {
	var e engagement.Engagement
	return &e, c.do(ctx, http.MethodPost, "/v1/engagements", CreateRequest{Repo: repo, Commit: commit}, &e)
}

// List returns every engagement.
func (c *Client) List(ctx context.Context) ([]*engagement.Engagement, error) {
	var es []*engagement.Engagement
	return es, c.do(ctx, http.MethodGet, "/v1/engagements", nil, &es)
}

// Get returns one engagement.
func (c *Client) Get(ctx context.Context, id string) (*engagement.Engagement, error) {
	var e engagement.Engagement
	return &e, c.do(ctx, http.MethodGet, "/v1/engagements/"+enc(id), nil, &e)
}

// SetBrief sets an engagement's brief.
func (c *Client) SetBrief(ctx context.Context, id, brief string) (*engagement.Engagement, error) {
	var e engagement.Engagement
	return &e, c.do(ctx, http.MethodPut, "/v1/engagements/"+enc(id)+"/brief", BriefRequest{Brief: brief}, &e)
}

// Propose submits manifests for approval.
func (c *Client) Propose(ctx context.Context, id string, manifests []string, rationale string) (*engagement.Engagement, error) {
	var e engagement.Engagement
	return &e, c.do(ctx, http.MethodPost, "/v1/engagements/"+enc(id)+"/proposal",
		ProposeRequest{Manifests: manifests, Rationale: rationale}, &e)
}

// Proposal returns the broker-rendered proposal.
func (c *Client) Proposal(ctx context.Context, id string) (*engagement.ProposalView, error) {
	var v engagement.ProposalView
	return &v, c.do(ctx, http.MethodGet, "/v1/engagements/"+enc(id)+"/proposal", nil, &v)
}

// Approve approves the proposal with the given hash.
func (c *Client) Approve(ctx context.Context, id, hash string) (*engagement.Engagement, error) {
	var e engagement.Engagement
	return &e, c.do(ctx, http.MethodPost, "/v1/engagements/"+enc(id)+"/approve", ApproveRequest{Hash: hash}, &e)
}

// Deny denies the current proposal.
func (c *Client) Deny(ctx context.Context, id, reason string) (*engagement.Engagement, error) {
	var e engagement.Engagement
	return &e, c.do(ctx, http.MethodPost, "/v1/engagements/"+enc(id)+"/deny", DenyRequest{Reason: reason}, &e)
}

// Suspend freezes a worker.
func (c *Client) Suspend(ctx context.Context, id, worker string) (*engagement.Engagement, error) {
	var e engagement.Engagement
	return &e, c.do(ctx, http.MethodPost, "/v1/engagements/"+enc(id)+"/workers/"+enc(worker)+"/suspend", nil, &e)
}

// Terminate removes a worker's container.
func (c *Client) Terminate(ctx context.Context, id, worker string) (*engagement.Engagement, error) {
	var e engagement.Engagement
	return &e, c.do(ctx, http.MethodPost, "/v1/engagements/"+enc(id)+"/workers/"+enc(worker)+"/terminate", nil, &e)
}

// Close tears an engagement down.
func (c *Client) Close(ctx context.Context, id string) (*engagement.Engagement, error) {
	var e engagement.Engagement
	return &e, c.do(ctx, http.MethodPost, "/v1/engagements/"+enc(id)+"/close", nil, &e)
}

// Amend submits an amended manifest for one worker.
func (c *Client) Amend(ctx context.Context, id, manifest, rationale string) (*engagement.Engagement, error) {
	var e engagement.Engagement
	return &e, c.do(ctx, http.MethodPost, "/v1/engagements/"+enc(id)+"/amendment",
		AmendRequest{Manifest: manifest, Rationale: rationale}, &e)
}

// Amendment returns the broker-rendered pending amendment.
func (c *Client) Amendment(ctx context.Context, id string) (*engagement.AmendmentView, error) {
	var v engagement.AmendmentView
	return &v, c.do(ctx, http.MethodGet, "/v1/engagements/"+enc(id)+"/amendment", nil, &v)
}

// ApproveAmendment approves the amendment with the given hash.
func (c *Client) ApproveAmendment(ctx context.Context, id, hash string) (*engagement.Engagement, error) {
	var e engagement.Engagement
	return &e, c.do(ctx, http.MethodPost, "/v1/engagements/"+enc(id)+"/amendment/approve", AmendmentDecision{Hash: hash}, &e)
}

// DenyAmendment denies the pending amendment.
func (c *Client) DenyAmendment(ctx context.Context, id, reason string) (*engagement.Engagement, error) {
	var e engagement.Engagement
	return &e, c.do(ctx, http.MethodPost, "/v1/engagements/"+enc(id)+"/amendment/deny", DenyRequest{Reason: reason}, &e)
}

// Review returns the broker-rendered review.
func (c *Client) Review(ctx context.Context, id string) (*engagement.ReviewView, error) {
	var v engagement.ReviewView
	return &v, c.do(ctx, http.MethodGet, "/v1/engagements/"+enc(id)+"/review", nil, &v)
}

// Recheck runs the current iteration's checks again.
func (c *Client) Recheck(ctx context.Context, id string) (*engagement.Engagement, error) {
	var e engagement.Engagement
	return &e, c.do(ctx, http.MethodPost, "/v1/engagements/"+enc(id)+"/review/recheck", nil, &e)
}

// Promote promotes exactly the review that was shown.
func (c *Client) Promote(ctx context.Context, id string, req engagement.PromoteRequest) (*engagement.Engagement, error) {
	var e engagement.Engagement
	return &e, c.do(ctx, http.MethodPost, "/v1/engagements/"+enc(id)+"/promote", req, &e)
}

// Reject sends the iteration back with feedback.
func (c *Client) Reject(ctx context.Context, id, feedback string) (*engagement.Engagement, error) {
	var e engagement.Engagement
	return &e, c.do(ctx, http.MethodPost, "/v1/engagements/"+enc(id)+"/reject", RejectRequest{Feedback: feedback}, &e)
}

// PM returns the broker-rendered PM the PO would start.
func (c *Client) PM(ctx context.Context, id string) (*engagement.PMView, error) {
	var v engagement.PMView
	return &v, c.do(ctx, http.MethodGet, "/v1/engagements/"+enc(id)+"/pm", nil, &v)
}

// ApprovePM approves the PM manifest with the given hash and starts it.
func (c *Client) ApprovePM(ctx context.Context, id, hash string) (*engagement.Engagement, error) {
	var e engagement.Engagement
	return &e, c.do(ctx, http.MethodPost, "/v1/engagements/"+enc(id)+"/pm/approve", AmendmentDecision{Hash: hash}, &e)
}

// Repos lists the target repos.
func (c *Client) Repos(ctx context.Context) ([]string, error) {
	var rs []string
	return rs, c.do(ctx, http.MethodGet, "/v1/repos", nil, &rs)
}

// AuditLog copies the raw audit log to w.
func (c *Client) AuditLog(ctx context.Context, w io.Writer) error {
	return c.do(ctx, http.MethodGet, "/v1/audit", nil, w)
}
