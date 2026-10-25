# toy

A small Go module for the Adim demo. It has a seeded bug: when the number
of items is not a multiple of the page size, `pager.Pages` loses the last,
partial page, and `pager.Page` refuses to return it. The tests pass anyway.
