package pager

import (
	"slices"
	"testing"
)

func TestPages(t *testing.T) {
	tests := []struct{ total, size, want int }{
		{0, 5, 0},
		{10, 5, 2},
		{6, 2, 3},
		{4, 0, 0},
	}
	for _, tt := range tests {
		if got := Pages(tt.total, tt.size); got != tt.want {
			t.Errorf("Pages(%d, %d) = %d, want %d", tt.total, tt.size, got, tt.want)
		}
	}
}

func TestPage(t *testing.T) {
	items := []string{"a", "b", "c", "d"}
	tests := []struct {
		n, size int
		want    []string
	}{
		{1, 2, []string{"a", "b"}},
		{2, 2, []string{"c", "d"}},
		{3, 2, nil},
		{0, 2, nil},
	}
	for _, tt := range tests {
		if got := Page(items, tt.n, tt.size); !slices.Equal(got, tt.want) {
			t.Errorf("Page(%d, %d) = %v, want %v", tt.n, tt.size, got, tt.want)
		}
	}
}
