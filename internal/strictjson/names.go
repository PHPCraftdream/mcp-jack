package strictjson

import (
	"reflect"
	"strings"
)

// ExactNames reports whether every member of a value returned by Scan is
// written exactly as the json tag it decodes to. encoding/json also accepts
// another letter case, which would hide a repeated member.
func ExactNames(value any, target reflect.Type) bool {
	for target.Kind() == reflect.Pointer {
		target = target.Elem()
	}
	switch v := value.(type) {
	case map[string]any:
		if target.Kind() != reflect.Struct {
			return true
		}
		fields := make(map[string]reflect.Type)
		for i := range target.NumField() {
			field := target.Field(i)
			name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			fields[name] = field.Type
		}
		for name, item := range v {
			field, ok := fields[name]
			if name == "" || !ok || !ExactNames(item, field) {
				return false
			}
		}
	case []any:
		if target.Kind() != reflect.Slice {
			return true
		}
		for _, item := range v {
			if !ExactNames(item, target.Elem()) {
				return false
			}
		}
	}
	return true
}
