// SPDX-License-Identifier: AGPL-3.0-only
package safejson

import (
	"encoding/json"
	"strings"
	"testing"
)

type sample struct {
	ID    string           `json:"id"`
	Items map[string][]int `json:"items"`
	Raw   json.RawMessage  `json:"raw"`
}

func TestStrictBoundaries(t *testing.T) {
	for _, s := range []string{`{"id":"a","id":"b"}`, `{"ID":"a"}`, `{"id":null}`, `{"id":"a","extra":1}`, `{"items":{"a":[null]}}`, `{"id":"a"} {}`, `{"items":{"a":[1.1]}}`} {
		var v sample
		if Decode([]byte(s), &v, 4096, false) == nil {
			t.Fatalf("accepted %s", s)
		}
	}
	var v sample
	if Decode([]byte(`{"id":"a","items":{"x":[1,2]},"raw":{"x":null}}`), &v, 4096, false) != nil || v.Items["x"][1] != 2 {
		t.Fatal("valid map/raw refused")
	}
}
func TestUnknownMetadataCannotAliasOrHideDuplicate(t *testing.T) {
	for _, s := range []string{`{"ID":"a"}`, `{"other":{"x":1,"x":2}}`, `{"raw":{"a":1,"\u0061":2}}`} {
		var v sample
		if Decode([]byte(s), &v, 4096, true) == nil {
			t.Fatal("ambiguous metadata accepted")
		}
	}
	var v sample
	if Decode([]byte(`{"id":"a","unknown":{"value":null}}`), &v, 4096, true) != nil {
		t.Fatal("unknown metadata refused")
	}
}
func TestResourceLimits(t *testing.T) {
	for _, data := range [][]byte{[]byte(strings.Repeat(`[`, 18) + `0` + strings.Repeat(`]`, 18)), {0xff}, []byte(`{"id":"long"}`)} {
		if Validate(data, 8) == nil {
			t.Fatal("unbounded or malformed input accepted")
		}
	}
	var v sample
	if Decode([]byte(`{}`), v, 10, false) == nil {
		t.Fatal("nonpointer accepted")
	}
}

func TestExplicitLargeStateBudgetDoesNotWidenSmallCallers(t *testing.T) {
	data := []byte(`{"value":"` + strings.Repeat("x", 140000) + `"}`)
	if Validate(data, 1048576) != nil || Validate(data, 131072) == nil || Validate([]byte(`{}`), 1048577) == nil {
		t.Fatal("explicit state and request budgets were not enforced")
	}
}
