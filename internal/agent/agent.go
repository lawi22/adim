// Package agent is adim-agent: the tool loop that runs in every worker
// container. It talks to the model only through adim-proxy, with the
// worker's own proxy token, and acts only through its tools, inside the
// sandbox mounts.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/anthropics/anthropic-sdk-go"
	"github.com/anthropics/anthropic-sdk-go/option"
)

// Defaults for a run.
const (
	DefaultMaxTurns  = 200
	DefaultMaxTokens = 8192
)

// Errors that end a run early.
var (
	// ErrRefused means the proxy refused the call: the budget or time
	// limit is spent, or the token was revoked.
	ErrRefused = errors.New("the proxy refused the model call")
	// ErrTurns means the model never called finish.
	ErrTurns = errors.New("turn limit reached")
)

// Toolbox is what an agent can do and how it is told so: the worker's
// sandbox tools, or the PM's.
type Toolbox interface {
	Definitions() []anthropic.ToolUnionParam
	Run(ctx context.Context, name string, input json.RawMessage) Result
	System(task Task) string // the system prompt
	Prompt(task Task) string // the first user message
}

// Messages is the part of the SDK the loop uses.
type Messages interface {
	New(ctx context.Context, body anthropic.MessageNewParams, opts ...option.RequestOption) (*anthropic.Message, error)
}

// Task is what the worker is asked to do, and as whom.
type Task struct {
	Engagement string
	Worker     string
	Role       string
	Model      string
	Brief      string // the PO's brief for the engagement
	Purpose    string // this worker's purpose, from its manifest
	Iteration  int    // 1, or more after the PO rejected earlier work
	Feedback   string // the PO's feedback on the previous iteration
}

// Config bounds a run.
type Config struct {
	MaxTurns  int
	MaxTokens int64
	Logger    *slog.Logger
}

// Outcome is how a run ended.
type Outcome struct {
	Summary string `json:"summary"`
	Turns   int    `json:"turns"`
	Denials int    `json:"denials"`
}

// Run drives the model until it calls finish.
func Run(ctx context.Context, m Messages, tools Toolbox, task Task, cfg Config) (*Outcome, error) {
	if cfg.MaxTurns <= 0 {
		cfg.MaxTurns = DefaultMaxTurns
	}
	if cfg.MaxTokens <= 0 {
		cfg.MaxTokens = DefaultMaxTokens
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	params := anthropic.MessageNewParams{
		Model:     task.Model,
		MaxTokens: cfg.MaxTokens,
		System:    []anthropic.TextBlockParam{{Text: tools.System(task)}},
		Tools:     tools.Definitions(),
		Messages:  []anthropic.MessageParam{anthropic.NewUserMessage(anthropic.NewTextBlock(tools.Prompt(task)))},
	}
	out := &Outcome{}
	for out.Turns < cfg.MaxTurns {
		out.Turns++
		msg, err := m.New(ctx, params)
		if err != nil {
			var apiErr *anthropic.Error
			if errors.As(err, &apiErr) && (apiErr.StatusCode == 401 || apiErr.StatusCode == 403) {
				return out, fmt.Errorf("%w: %w", ErrRefused, err)
			}
			return out, fmt.Errorf("model call: %w", err)
		}
		params.Messages = append(params.Messages, msg.ToParam())

		var results []anthropic.ContentBlockParamUnion
		var text []string
		for _, block := range msg.Content {
			switch b := block.AsAny().(type) {
			case anthropic.TextBlock:
				text = append(text, b.Text)
			case anthropic.ToolUseBlock:
				res := tools.Run(ctx, b.Name, b.Input)
				log.Info("tool", "turn", out.Turns, "tool", b.Name, "input", preview(b.Input), "error", res.IsError, "denied", res.Denied != nil)
				if res.Denied != nil {
					out.Denials++
				}
				if res.Done {
					out.Summary = res.Summary
					return out, nil
				}
				results = append(results, anthropic.NewToolResultBlock(b.ID, res.Text, res.IsError))
			}
		}
		if len(results) == 0 {
			// The model stopped without calling finish: take its last words
			// as the summary.
			out.Summary = strings.Join(text, "\n")
			log.Info("ended without finish", "turn", out.Turns, "stop_reason", msg.StopReason)
			return out, nil
		}
		params.Messages = append(params.Messages, anthropic.NewUserMessage(results...))
	}
	return out, ErrTurns
}

// preview shortens a tool input for the log.
func preview(raw json.RawMessage) string {
	s := string(raw)
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}
