package audit

import (
	"encoding/json"
	"testing"

	"github.com/lawi22/adim/internal/canonjson"
)

func decodeLoose(line string) (Entry, error) {
	var e Entry
	err := json.Unmarshal([]byte(line), &e)
	return e, err
}

func mustCanon(t *testing.T, e Entry) string {
	t.Helper()
	b, err := canonjson.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
