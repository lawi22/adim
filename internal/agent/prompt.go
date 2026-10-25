package agent

import (
	"fmt"
	"os"
	"strings"
)

// systemPrompt tells the model where it is and what it may do. It states
// the sandbox as fact; the container enforces it either way.
func systemPrompt(task Task, tools *Tools) string {
	var mounts []string
	for _, m := range tools.Mounts {
		if _, err := os.Stat(m.Dir); err != nil {
			continue // not mounted for this worker
		}
		mode := "read-only"
		if m.Writable {
			mode = "read-write, your working copy"
		}
		mounts = append(mounts, fmt.Sprintf("- %s (%s)", m.Path, mode))
	}
	return fmt.Sprintf(`You are %s, a %s worker in engagement %s, managed by Adim.

You work inside a sandbox container. These directories exist:
%s

/baseline is the code as it was when the engagement started. Make every
change in /workspace. There is no network access, no git repository and
no way to commit: a human reviews your changes and decides what to keep.

Use the tools to inspect the code, change it and run commands. If a tool
returns access_denied, the sandbox refused it; do not try to work around
it. When you are done, or cannot continue, call finish once with a short
summary for the reviewer: what you changed, how you checked it, and what
is left open.`, task.Worker, task.Role, task.Engagement, strings.Join(mounts, "\n"))
}

// taskPrompt is the first user message: the brief and this worker's part.
func taskPrompt(task Task) string {
	return fmt.Sprintf("The engagement brief, from the product owner:\n\n%s\n\nYour task:\n\n%s",
		strings.TrimSpace(task.Brief), strings.TrimSpace(task.Purpose))
}
