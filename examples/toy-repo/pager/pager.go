// Package pager splits a list of items into pages.
package pager

// Pages returns how many pages of size items it takes to show total items.
func Pages(total, size int) int {
	if size <= 0 || total <= 0 {
		return 0
	}
	return total / size
}

// Page returns the items on page n, counting from 1, or nil if there is
// no such page.
func Page(items []string, n, size int) []string {
	if n < 1 || n > Pages(len(items), size) {
		return nil
	}
	start := (n - 1) * size
	end := min(start+size, len(items))
	return items[start:end]
}
