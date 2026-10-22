package ids

import "testing"

func TestValid(t *testing.T) {
	tests := []struct {
		name  string
		valid func(string) bool
		in    string
		want  bool
	}{
		{"engagement", ValidEngagement, "eng-0001", true},
		{"long engagement", ValidEngagement, "eng-123456", true},
		{"short engagement", ValidEngagement, "eng-1", false},
		{"engagement suffix", ValidEngagement, "eng-0001/x", false},
		{"worker", ValidWorker, "coder-1", true},
		{"worker path", ValidWorker, "../coder-1", false},
		{"worker uppercase", ValidWorker, "Coder", false},
		{"worker too long", ValidWorker, "a234567890123456789012345678901234", false},
		{"role", ValidRole, "tester", true},
		{"role definition", ValidRole, "#Profile", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.valid(tt.in); got != tt.want {
				t.Errorf("valid(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}
