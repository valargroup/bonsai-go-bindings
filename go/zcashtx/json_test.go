package zcashtx

import (
	"strings"
	"testing"
)

// The description's types come from the Rust source, so a field that Go lacks means a
// stale generated file. decodeJSON refuses it rather than dropping it.
func TestDecodeRefusesUnknownFieldsAndBadHex(t *testing.T) {
	txid := strings.Repeat("ab", 32)
	for _, bad := range []string{
		`{"txid":"` + txid + `","extra":1}`,
		`{"txid":"` + txid[2:] + `"}`,
		`{"txid":"` + txid + `"} {}`,
	} {
		var j parsedJSON
		if err := decodeJSON([]byte(bad), &j); err == nil {
			t.Errorf("decodeJSON(%s) succeeded", bad)
		}
	}
	var j parsedJSON
	if err := decodeJSON([]byte(`{"txid":"`+txid+`"}`), &j); err != nil || TxID(j.TxID)[0] != 0xab {
		t.Fatalf("decodeJSON: %v, %x", err, j.TxID)
	}
}
