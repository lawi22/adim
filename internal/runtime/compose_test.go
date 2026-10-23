package runtime

import (
	"os"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestComposeSocketOnlyInBroker is invariant 1 for the deployment: in
// deploy/compose.yaml only adimd mounts the Docker socket.
func TestComposeSocketOnlyInBroker(t *testing.T) {
	b, err := os.ReadFile("../../deploy/compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Services map[string]struct {
			Volumes    []any `yaml:"volumes"`
			Privileged bool  `yaml:"privileged"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc.Services["adimd"]; !ok {
		t.Fatal("no adimd service")
	}
	for name, svc := range doc.Services {
		if svc.Privileged {
			t.Errorf("service %s is privileged", name)
		}
		for _, v := range svc.Volumes {
			mentions := strings.Contains(strings.ToLower(yamlString(t, v)), "docker.sock")
			if mentions && name != "adimd" {
				t.Errorf("invariant 1: service %s mounts the Docker socket", name)
			}
		}
	}
}

func yamlString(t *testing.T, v any) string {
	t.Helper()
	b, err := yaml.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
