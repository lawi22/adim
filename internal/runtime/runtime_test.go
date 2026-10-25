package runtime

import (
	"slices"
	"strings"
	"testing"
)

func validSpec() Spec {
	return Spec{
		Engagement: "eng-0001",
		Worker:     "coder-1",
		UID:        70001,
		Image:      "adim/agent-go:dev",
		Env:        map[string]string{"ADIM_WORKER": "coder-1"},
		Mounts: []Mount{
			{Subpath: "sandboxes/eng-0001/baseline", Target: TargetBaseline, ReadOnly: true},
			{Subpath: "sandboxes/eng-0001/workers/coder-1/workspace", Target: TargetWorkspace},
		},
		Limits: DefaultLimits,
	}
}

// TestHostConfigHardening checks invariant 2's flags without Docker; the
// integration tests check the same on real containers.
func TestHostConfigHardening(t *testing.T) {
	s := validSpec()
	hc := HostConfig(&s, "adim-state", "")
	cfg := containerConfig(&s)

	if cfg.User != "70001:70001" {
		t.Errorf("User = %q", cfg.User)
	}
	if !slices.Equal(hc.CapDrop, []string{"ALL"}) || len(hc.CapAdd) != 0 {
		t.Errorf("CapDrop = %v, CapAdd = %v", hc.CapDrop, hc.CapAdd)
	}
	for _, opt := range []string{"no-new-privileges:true", "seccomp=builtin"} {
		if !slices.Contains(hc.SecurityOpt, opt) {
			t.Errorf("SecurityOpt %v missing %s", hc.SecurityOpt, opt)
		}
	}
	if !hc.ReadonlyRootfs || hc.Privileged {
		t.Errorf("ReadonlyRootfs = %v, Privileged = %v", hc.ReadonlyRootfs, hc.Privileged)
	}
	if !strings.HasPrefix(hc.Tmpfs["/tmp"], "rw,exec,nosuid,nodev,size=") {
		t.Errorf("Tmpfs = %v", hc.Tmpfs)
	}
	if hc.Memory <= 0 || hc.MemorySwap != hc.Memory || hc.NanoCPUs <= 0 || hc.PidsLimit == nil || *hc.PidsLimit <= 0 {
		t.Errorf("limits = memory %d swap %d cpus %d pids %v", hc.Memory, hc.MemorySwap, hc.NanoCPUs, hc.PidsLimit)
	}
	if string(hc.NetworkMode) != "adim-eng-0001-coder-1" {
		t.Errorf("NetworkMode = %q", hc.NetworkMode)
	}
	if string(hc.IpcMode) != "private" || hc.PidMode != "" || hc.UsernsMode != "" {
		t.Errorf("namespaces: ipc %q pid %q userns %q", hc.IpcMode, hc.PidMode, hc.UsernsMode)
	}
	if len(hc.Binds) != 0 || len(hc.PortBindings) != 0 || len(hc.Devices) != 0 {
		t.Errorf("binds %v ports %v devices %v", hc.Binds, hc.PortBindings, hc.Devices)
	}
	for _, m := range hc.Mounts {
		if string(m.Type) != "volume" || m.Source != "adim-state" || m.VolumeOptions == nil || !strings.HasPrefix(m.VolumeOptions.Subpath, "sandboxes/") {
			t.Errorf("mount %+v is not a state-volume subpath", m)
		}
		if m.ReadOnly != (m.Target != TargetWorkspace) {
			t.Errorf("mount %s ReadOnly = %v", m.Target, m.ReadOnly)
		}
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		edit    func(*Spec)
		wantErr string
	}{
		{"valid", func(*Spec) {}, ""},
		{"root uid", func(s *Spec) { s.UID = 0 }, "uid 0 is below 1000"},
		{"system uid", func(s *Spec) { s.UID = 999 }, "below 1000"},
		{"no image", func(s *Spec) { s.Image = "" }, "no image"},
		{"zero memory", func(s *Spec) { s.Limits.MemoryBytes = 0 }, "must be positive"},
		{"zero pids", func(s *Spec) { s.Limits.Pids = 0 }, "must be positive"},
		{"writable baseline", func(s *Spec) { s.Mounts[0].ReadOnly = false }, "/baseline must be read-only"},
		{"docker socket target", func(s *Spec) {
			s.Mounts = append(s.Mounts, Mount{Subpath: "sandboxes/x", Target: "/var/run/docker.sock"})
		}, "not allowed"},
		{"audit log subpath", func(s *Spec) { s.Mounts[0].Subpath = "audit.jsonl" }, "not a clean path under sandboxes/"},
		{"traversal subpath", func(s *Spec) { s.Mounts[1].Subpath = "sandboxes/../audit.jsonl" }, "not a clean path"},
		{"duplicate target", func(s *Spec) { s.Mounts[1].Target = TargetBaseline; s.Mounts[1].ReadOnly = true }, "mounted twice"},
		{"bad env", func(s *Spec) { s.Env["A=B"] = "x" }, "invalid environment variable"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := validSpec()
			tt.edit(&s)
			err := s.Validate()
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("Validate() error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Validate() error = %v, want %q", err, tt.wantErr)
			}
		})
	}
}
