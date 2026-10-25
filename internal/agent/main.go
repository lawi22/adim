package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/anthropics/anthropic-sdk-go"
	"github.com/anthropics/anthropic-sdk-go/option"

	"github.com/lawi22/adim/internal/pmapi"
)

// Exit codes of adim-agent.
const (
	ExitFinished = 0
	ExitError    = 1
	ExitRefused  = 3
	ExitTurns    = 4
)

// pmRole is the role the broker gives the PM.
const pmRole = "pm"

// Main runs the agent from the environment the broker sets, and returns
// the process exit code. The outcome is printed to stdout as one JSON
// line; the log goes to stderr.
func Main(ctx context.Context, getenv func(string) string, environ []string, stdout, stderr io.Writer) int {
	log := slog.New(slog.NewJSONHandler(stderr, nil))
	task := Task{
		Engagement: getenv("ADIM_ENGAGEMENT"),
		Worker:     getenv("ADIM_WORKER"),
		Role:       getenv("ADIM_ROLE"),
		Model:      getenv("ADIM_MODEL"),
		Brief:      getenv("ADIM_BRIEF"),
		Purpose:    getenv("ADIM_PURPOSE"),
		Feedback:   getenv("ADIM_FEEDBACK"),
	}
	task.Iteration, _ = strconv.Atoi(getenv("ADIM_ITERATION"))
	url, token := getenv("ADIM_PROXY_URL"), getenv("ADIM_PROXY_TOKEN")
	if task.Model == "" || url == "" || token == "" {
		log.Error("missing ADIM_MODEL, ADIM_PROXY_URL or ADIM_PROXY_TOKEN")
		return ExitError
	}
	client := anthropic.NewClient(
		option.WithBaseURL(url),
		option.WithAPIKey(token),
		option.WithMaxRetries(2),
		option.WithRequestTimeout(10*time.Minute),
	)
	var tools Toolbox = &Tools{Mounts: DefaultMounts, Env: commandEnv(environ)}
	if task.Role == pmRole {
		sock := getenv("ADIM_PM_SOCKET")
		if sock == "" {
			log.Error("missing ADIM_PM_SOCKET")
			return ExitError
		}
		tools = &PMTools{FS: &Tools{Mounts: PMMounts}, Client: pmapi.NewClient(sock)}
	}
	log.Info("starting", "engagement", task.Engagement, "worker", task.Worker, "model", task.Model, "iteration", task.Iteration)
	out, err := Run(ctx, &client.Messages, tools, task, Config{Logger: log})
	code := ExitFinished
	status := "finished"
	switch {
	case errors.Is(err, ErrRefused):
		code, status = ExitRefused, "refused"
	case errors.Is(err, ErrTurns):
		code, status = ExitTurns, "turn limit"
	case err != nil:
		code, status = ExitError, "error"
	}
	if err != nil {
		log.Error("stopped", "err", err)
	}
	line, _ := json.Marshal(struct {
		Status string `json:"status"`
		*Outcome
	}{status, out})
	_, _ = fmt.Fprintln(stdout, string(line))
	return code
}

// commandEnv is the environment for run_command: the agent's own, minus
// its proxy token, which commands have no use for.
func commandEnv(environ []string) []string {
	var out []string
	for _, kv := range environ {
		if !strings.HasPrefix(kv, "ADIM_PROXY_TOKEN=") {
			out = append(out, kv)
		}
	}
	return out
}
