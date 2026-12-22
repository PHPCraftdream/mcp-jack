package strictjson

import (
	"reflect"
	"testing"
)

func TestExactNamesRefusesAnotherLetterCaseAtEveryDepth(t *testing.T) {
	type inner struct {
		Path string `json:"path,omitempty"`
	}
	type config struct {
		Admin bool    `json:"native_admin"`
		Store *inner  `json:"store,omitempty"`
		Items []inner `json:"items"`
	}
	for document, want := range map[string]bool{
		`{"native_admin":true,"store":{"path":"a"},"items":[{"path":"b"}]}`: true,
		`{"store":null,"items":null}`:                                       true,
		`{"native_admin":false,"Native_Admin":true}`:                        false,
		`{"store":{"Path":"a"}}`:                                            false,
		`{"items":[{"path":"a"},{"PATH":"b"}]}`:                             false,
		`{"other":1}`:                                                       false,
		`{"":1}`:                                                            false,
	} {
		value, err := Scan([]byte(document))
		if err != nil {
			t.Fatal(document, err)
		}
		if got := ExactNames(value, reflect.TypeFor[*config]()); got != want {
			t.Errorf("%s: %v, want %v", document, got, want)
		}
	}
}
