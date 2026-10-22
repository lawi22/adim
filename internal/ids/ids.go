// Package ids defines the syntax of logical identifiers shared across
// Adim: engagements, workers and roles.
package ids

import "regexp"

var (
	engagementRe = regexp.MustCompile(`^eng-[0-9]{4,}$`)
	nameRe       = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

// Descriptions of the valid syntax, for error messages.
const (
	EngagementSyntax = `"eng-" followed by at least 4 digits`
	NameSyntax       = "lowercase letters, digits and dashes, starting with a letter, at most 32 characters"
)

// ValidEngagement reports whether s is an engagement ID such as eng-0001.
func ValidEngagement(s string) bool { return engagementRe.MatchString(s) }

// ValidWorker reports whether s is a worker name such as coder-1.
func ValidWorker(s string) bool { return nameRe.MatchString(s) }

// ValidRole reports whether s is a role name such as coder.
func ValidRole(s string) bool { return nameRe.MatchString(s) }
