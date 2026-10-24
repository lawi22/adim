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

// TestComposeKeyOnlyInProxy is invariant 3 for the deployment: only
// adim-proxy receives the API key, and the proxy reaches neither the
// Docker socket nor the broker's state.
func TestComposeKeyOnlyInProxy(t *testing.T) {
	b, err := os.ReadFile("../../deploy/compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Services map[string]map[string]any `yaml:"services"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	proxy, ok := doc.Services["adim-proxy"]
	if !ok {
		t.Fatal("no adim-proxy service")
	}
	if !strings.Contains(yamlString(t, proxy["secrets"]), "anthropic_api_key") {
		t.Error("adim-proxy does not receive the API key")
	}
	if v := strings.ToLower(yamlString(t, proxy["volumes"])); strings.Contains(v, "docker.sock") || strings.Contains(v, "adim-state") {
		t.Errorf("adim-proxy mounts broker resources: %s", v)
	}
	for name, svc := range doc.Services {
		if name == "adim-proxy" {
			continue
		}
		for _, k := range []string{"secrets", "environment", "env_file", "volumes"} {
			if strings.Contains(strings.ToLower(yamlString(t, svc[k])), "anthropic") {
				t.Errorf("invariant 3: service %s gets the API key through %s", name, k)
			}
		}
	}
}
