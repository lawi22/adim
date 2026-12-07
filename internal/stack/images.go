// Package stack runs adim's own containers, adimd and adim-proxy, on a
// Docker-compatible engine: what `adim up`, `adim down` and `adim status`
// do. Agents are started later, by adimd.
package stack

import (
	"errors"
	"fmt"

	"github.com/lawi22/adim/internal/checks"
)

// Images are the images a stack runs.
type Images struct {
	Broker   string
	Proxy    string
	Agent    string // what the catalog's adim/agent-go maps to
	Gitleaks string
}

// The release workflow sets these with -ldflags -X to the digest-pinned
// images it pushed, so a release CLI always runs exactly its own images.
var (
	releaseBroker string
	releaseProxy  string
	releaseAgent  string
)

// AgentImageName is the catalog's name for the Go agent image.
const AgentImageName = "adim/agent-go"

// Local are the images `make images` builds.
func Local() Images {
	return Images{
		Broker:   "adim/broker:dev",
		Proxy:    "adim/proxy:dev",
		Agent:    "adim/agent-go:dev",
		Gitleaks: checks.DefaultGitleaksImage,
	}
}

// Release are the images this binary was released with.
func Release() (Images, error) {
	if releaseBroker == "" || releaseProxy == "" || releaseAgent == "" {
		return Images{}, errors.New("this adim is a development build with no release images; use -images local after `make images`")
	}
	return Images{Broker: releaseBroker, Proxy: releaseProxy, Agent: releaseAgent, Gitleaks: checks.DefaultGitleaksImage}, nil
}

// HasRelease reports whether this binary carries release images.
func HasRelease() bool { _, err := Release(); return err == nil }

// Select returns the images named by which: "release" or "local".
func Select(which string) (Images, error) {
	switch which {
	case "release":
		return Release()
	case "local":
		return Local(), nil
	default:
		return Images{}, fmt.Errorf("images %q: want release or local", which)
	}
}
