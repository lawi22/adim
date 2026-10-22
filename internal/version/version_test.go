package version

import (
	"runtime"
	"strings"
	"testing"
)

func TestFormat(t *testing.T) {
	tests := []struct {
		name                          string
		binary, ver, commit, os, arch string
		want                          string
	}{
		{"dev build", "adimd", "dev", "unknown", "darwin", "arm64", "adimd dev (unknown, darwin/arm64)"},
		{"release build", "adim", "v0.1.0", "abc1234", "linux", "arm64", "adim v0.1.0 (abc1234, linux/arm64)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := format(tt.binary, tt.ver, tt.commit, tt.os, tt.arch); got != tt.want {
				t.Errorf("format() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestStringUsesRuntimePlatform(t *testing.T) {
	got := String("adim-proxy")
	if !strings.HasPrefix(got, "adim-proxy ") || !strings.HasSuffix(got, runtime.GOOS+"/"+runtime.GOARCH+")") {
		t.Errorf("String() = %q, want binary name and %s/%s", got, runtime.GOOS, runtime.GOARCH)
	}
}
