package canonjson

import (
	"strings"
	"testing"
)

func TestMarshal(t *testing.T) {
	tests := []struct {
		name string
		in   any
		want string
	}{
		{"literals", []any{nil, true, false}, `[null,true,false]`},
		{"integers", []any{0, -1, 42, maxSafeInt, -maxSafeInt}, `[0,-1,42,9007199254740991,-9007199254740991]`},
		{"integral float", 3.0, `3`},
		// RFC 8785 section 3.2.2.2.
		{"string escaping", "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"/", `"€$\u000f\nA'B\"\\\\\"/"`},
		{"no html escaping", "<a>&\u2028", "\"<a>&\u2028\""},
		{"nested and compact", map[string]any{"b": []any{1, map[string]any{"d": 1, "c": 2}}, "a": "x"}, `{"a":"x","b":[1,{"c":2,"d":1}]}`},
		// RFC 8785 section 3.2.3: UTF-16 order puts the emoji before U+FB33.
		{"utf16 key order", map[string]any{
			"\u20ac": "Euro Sign", "\r": "Carriage Return", "\ufb33": "Hebrew Letter Dalet With Dagesh",
			"1": "One", "\U0001F600": "Emoji: Grinning Face", "\u0080": "Control", "\u00f6": "Latin Small Letter O With Diaeresis",
		}, "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\",\"\u00f6\":\"Latin Small Letter O With Diaeresis\",\"\u20ac\":\"Euro Sign\",\"\U0001F600\":\"Emoji: Grinning Face\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}"},
		{"struct tags", struct {
			Z int    `json:"z"`
			A string `json:"a"`
		}{1, "b"}, `{"a":"b","z":1}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Marshal(tt.in)
			if err != nil {
				t.Fatalf("Marshal() error = %v", err)
			}
			if string(got) != tt.want {
				t.Errorf("Marshal() = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestMarshalRejectsUnsupportedNumbers(t *testing.T) {
	for _, in := range []any{1.5, int64(maxSafeInt + 1), 1e300} {
		if _, err := Marshal(in); err == nil || !strings.Contains(err.Error(), "unsupported number") {
			t.Errorf("Marshal(%v) error = %v, want unsupported number", in, err)
		}
	}
}
