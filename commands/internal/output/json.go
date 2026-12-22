// Package output writes the result line of spec 07 section 3.
package output

import (
	"strconv"
	"unicode/utf8"
)

// Object is a JSON object whose members keep their order.
type Object []Member

// Member is a name, which is a string, and a value.
type Member [2]any

// Line returns compact JSON followed by LF. Values are Object, []Object,
// string, bool, int64, uint64, *int64 and nil.
func Line(value any) []byte { return append(appendValue(nil, value), '\n') }

func appendValue(out []byte, value any) []byte {
	switch v := value.(type) {
	case Object:
		out = append(out, '{')
		for i, member := range v {
			if i > 0 {
				out = append(out, ',')
			}
			out = append(appendString(out, member[0].(string)), ':')
			out = appendValue(out, member[1])
		}
		return append(out, '}')
	case []Object:
		out = append(out, '[')
		for i, item := range v {
			if i > 0 {
				out = append(out, ',')
			}
			out = appendValue(out, item)
		}
		return append(out, ']')
	case string:
		return appendString(out, v)
	case bool:
		return strconv.AppendBool(out, v)
	case int64:
		return strconv.AppendInt(out, v, 10)
	case uint64:
		return strconv.AppendUint(out, v, 10)
	case *int64:
		if v != nil {
			return strconv.AppendInt(out, *v, 10)
		}
	}
	return append(out, "null"...)
}

// Only the quote, the backslash and controls are escaped.
func appendString(out []byte, value string) []byte {
	const hex = "0123456789abcdef"
	out = append(out, '"')
	for _, r := range value {
		switch r {
		case '"', '\\':
			out = append(out, '\\', byte(r))
		case '\b':
			out = append(out, '\\', 'b')
		case '\t':
			out = append(out, '\\', 't')
		case '\n':
			out = append(out, '\\', 'n')
		case '\f':
			out = append(out, '\\', 'f')
		case '\r':
			out = append(out, '\\', 'r')
		default:
			if r < 0x20 {
				out = append(out, '\\', 'u', '0', '0', hex[r>>4], hex[r&0xf])
			} else {
				out = utf8.AppendRune(out, r)
			}
		}
	}
	return append(out, '"')
}
