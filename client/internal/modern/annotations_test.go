package modern

import (
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// nested wraps core in depth levels of prefix and suffix.
func nested(depth int, prefix, core, suffix string) []byte {
	return []byte(strings.Repeat(prefix, depth) + core + strings.Repeat(suffix, depth))
}

// TestValidateAnnotationsDeepSchemaIsLinear covers a hostile tools/list: the
// path of a deep schema must not be copied at every level.
func TestValidateAnnotationsDeepSchemaIsLinear(t *testing.T) {
	schema := nested(9000, `{"a":`, `{}`, `}`)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if check := ValidateAnnotations(schema); !check.Valid {
		t.Fatalf("a schema without annotations is refused: %+v", check)
	}
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 64<<20 {
		t.Fatalf("a %d byte schema allocated %d MiB", len(schema), allocated>>20)
	}
}

// TestValidateAnnotationsPropertyDepthIsBounded pins the reachability bound
// that keeps depth and number of annotations from multiplying.
func TestValidateAnnotationsPropertyDepthIsBounded(t *testing.T) {
	leaf := `{"type":"string","x-mcp-header":"Name"}`
	for depth, valid := range map[int]bool{1: true, maxPropertyDepth: true, maxPropertyDepth + 1: false} {
		check := ValidateAnnotations(nested(depth, `{"properties":{"p":`, leaf, `}}`))
		if check.Valid != valid || (!valid && check.Reason != ReasonAnnotationNotStaticallyReachable) {
			t.Errorf("depth %d: %+v, want valid=%v", depth, check, valid)
		}
	}
	var leaves []string
	for i := range 2000 {
		leaves = append(leaves, `"q`+strconv.Itoa(i)+`":{"x-mcp-header":"n`+strconv.Itoa(i)+`"}`)
	}
	wide := nested(4000, `{"properties":{"p":`, `{"properties":{`+strings.Join(leaves, ",")+`}}`, `}}`)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if check := ValidateAnnotations(wide); check.Valid {
		t.Fatal("annotations below the bound are accepted")
	}
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 64<<20 {
		t.Fatalf("a %d byte schema allocated %d MiB", len(wide), allocated>>20)
	}
}
