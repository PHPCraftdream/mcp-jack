package stream_test

import (
	"reflect"
	"slices"
	"testing"

	"github.com/PHPCraftdream/mcp-jack/client/stream"
)

// The public types are aliases of internal ones, so every exported field is
// public API: test hooks must not become one.
func TestExpectationExportsOnlyCallerFields(t *testing.T) {
	var got []string
	for _, field := range reflect.VisibleFields(reflect.TypeFor[stream.Expectation]()) {
		if field.IsExported() {
			got = append(got, field.Name)
		}
	}
	want := []string{"Now", "Window", "Keys", "RequestSig", "FrameMaxBytes", "StreamIdle", "Consumer"}
	if !slices.Equal(got, want) {
		t.Fatalf("exported fields = %v, want %v", got, want)
	}
}
