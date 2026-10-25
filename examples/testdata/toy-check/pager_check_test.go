package pager

// This test is not part of the toy repo: Adim's tests add it to a
// worker's finished workspace to check that the seeded bug is fixed,
// whatever tests the worker wrote.

import (
	"slices"
	"testing"
)

func TestAdimCheckPartialLastPage(t *testing.T) {
	for _, tt := range []struct{ total, size, want int }{{10, 3, 4}, {1, 10, 1}, {7, 7, 1}, {0, 3, 0}} {
		if got := Pages(tt.total, tt.size); got != tt.want {
			t.Errorf("Pages(%d, %d) = %d, want %d", tt.total, tt.size, got, tt.want)
		}
	}
	items := []string{"a", "b", "c", "d", "e"}
	if got := Page(items, 3, 2); !slices.Equal(got, []string{"e"}) {
		t.Errorf("Page(items, 3, 2) = %v, want [e]", got)
	}
	if got := Page(items, 4, 2); got != nil {
		t.Errorf("Page(items, 4, 2) = %v, want nil", got)
	}
}
