package agent

import (
	"fmt"
	"os"
	"strings"
)

// System is a worker's system prompt.
func (t *Tools) System(task Task) string { return systemPrompt(task, t) }

// Prompt is a worker's first message.
func (t *Tools) Prompt(task Task) string { return taskPrompt(task) }

// systemPrompt tells the model where it is and what it may do. It states
// the sandbox as fact; the container enforces it either way.
func systemPrompt(task Task, tools *Tools) string {
	var mounts []string
	workspace := false
	for _, m := range tools.Mounts {
		if _, err := os.Stat(m.Dir); err != nil {
			continue // not mounted for this worker
		}
		mode := "read-only"
		switch {
		case m.Writable:
			mode, workspace = "read-write, your working copy", true
		case m.Path == "/inputs":
			mode = "read-only copies of other workers' workspaces, one directory per worker"
		}
		mounts = append(mounts, fmt.Sprintf("- %s (%s)", m.Path, mode))
	}
	where := "Make every change in /workspace."
	if !workspace {
		where = "You have no workspace and cannot change files; run_command runs in your first /inputs directory, on a read-only copy."
	}
	return fmt.Sprintf(`You are %s, a %s worker in engagement %s, managed by Adim.

You work inside a sandbox container. These directories exist:
%s

/baseline is the code as it was when the engagement started. %s There
is no network access, no git repository and no way to commit: a human
reviews your changes and decides what to keep.

Use the tools to inspect the code, change it and run commands. If a tool
returns access_denied, the sandbox refused it; do not try to work around
it. When you are done, or cannot continue, call finish once with a short
summary for the reviewer: what you changed, how you checked it, and what
is left open.`, task.Worker, task.Role, task.Engagement, strings.Join(mounts, "\n"), where)
}

// taskPrompt is the first user message: the brief, this worker's part
// and, after a rejection, the product owner's feedback.
func taskPrompt(task Task) string {
	p := fmt.Sprintf("The engagement brief, from the product owner:\n\n%s\n\nYour task:\n\n%s",
		strings.TrimSpace(task.Brief), strings.TrimSpace(task.Purpose))
	if task.Iteration > 1 && strings.TrimSpace(task.Feedback) != "" {
		p += fmt.Sprintf("\n\nThis is iteration %d. The product owner reviewed the previous iteration and sent it back with this feedback:\n\n%s\n\nYour sandbox still holds your earlier work; address the feedback.",
			task.Iteration, strings.TrimSpace(task.Feedback))
	}
	return p
}
