package strictjson

import (
	"encoding/json"
	"strconv"
	"strings"
)

// Fields reads one object with exact member names. A missing, null or wrongly
// typed member fails; Close also fails when a member was never asked for.
type Fields struct {
	members map[string]any
	read    map[string]bool
	failed  bool
}

// Object starts reading a value returned by Scan.
func Object(value any) *Fields {
	members, ok := value.(map[string]any)
	return &Fields{members: members, read: make(map[string]bool), failed: !ok}
}

func (f *Fields) take(name string) (any, bool) {
	value, ok := f.members[name]
	f.read[name] = true
	return value, ok
}

// Has reports whether the member is present, for optional members.
func (f *Fields) Has(name string) bool { _, ok := f.members[name]; return ok }

// Value returns a required member of any type.
func (f *Fields) Value(name string) any {
	value, ok := f.take(name)
	if !ok {
		f.failed = true
	}
	return value
}

func (f *Fields) String(name string) string {
	value, ok := f.Value(name).(string)
	f.failed = f.failed || !ok
	return value
}

func (f *Fields) Bool(name string) bool {
	value, ok := f.Value(name).(bool)
	f.failed = f.failed || !ok
	return value
}

func (f *Fields) Array(name string) []any {
	value, ok := f.Value(name).([]any)
	f.failed = f.failed || !ok
	return value
}

// Int accepts an integer literal: no fraction, no exponent and no -0, which
// other JSON libraries read as a floating-point number.
func (f *Fields) Int(name string) int64 {
	number, ok := f.Value(name).(json.Number)
	value, err := strconv.ParseInt(string(number), 10, 64)
	f.failed = f.failed || !ok || err != nil || string(number) == "-0" || strings.ContainsAny(string(number), ".eE")
	return value
}

func (f *Fields) Uint(name string) uint64 {
	number, ok := f.Value(name).(json.Number)
	value, err := strconv.ParseUint(string(number), 10, 64)
	f.failed = f.failed || !ok || err != nil
	return value
}

// NullableInt requires the member and allows null.
func (f *Fields) NullableInt(name string) *int64 {
	if value, ok := f.members[name]; ok && value == nil {
		f.read[name] = true
		return nil
	}
	value := f.Int(name)
	return &value
}

// OK reports whether every member read so far was valid.
func (f *Fields) OK() bool { return !f.failed }

// Close is OK and no unread member.
func (f *Fields) Close() bool {
	for name := range f.members {
		if !f.read[name] {
			return false
		}
	}
	return !f.failed
}
