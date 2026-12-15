package ffi

import (
	"strings"
	"testing"
)

func TestABIMatches(t *testing.T) {
	if abiErr != nil {
		t.Fatal(abiErr)
	}
}

func TestVersion(t *testing.T) {
	v, err := Version()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(v), "valar-bindings ") {
		t.Fatalf("Version() = %q", v)
	}
}
