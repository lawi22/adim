package checks

import (
	"os"
	"strings"
	"testing"
)

// TestGitleaksPinMatchesMakefile: `make images` pulls the image adimd runs.
func TestGitleaksPinMatchesMakefile(t *testing.T) {
	b, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "GITLEAKS_IMAGE := "+DefaultGitleaksImage+"\n") {
		t.Errorf("Makefile's GITLEAKS_IMAGE is not %s", DefaultGitleaksImage)
	}
	if !strings.Contains(DefaultGitleaksImage, "@sha256:") {
		t.Error("the gitleaks image is not pinned by digest")
	}
}
