// Package jackaccept holds the Jack-Accept token grammar (spec 05 section 1.1)
// shared by the server and the gateway.
package jackaccept

import "strings"

// AcceptsS1 reports whether the Jack-Accept header lines carry the token s1.
// A line the grammar does not admit contributes no token.
func AcceptsS1(values []string) bool {
	for _, line := range values {
		if lineHasS1(line) {
			return true
		}
	}
	return false
}

func lineHasS1(line string) bool {
	found := false
	for _, part := range strings.Split(strings.Trim(line, " "), ",") {
		token := strings.Trim(part, " ")
		if !isToken(token) {
			return false
		}
		found = found || token == "s1"
	}
	return found
}

// isToken reports whether s is 1*( %x2D / %x30-39 / %x41-5A / %x61-7A ).
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '-', c >= '0' && c <= '9', c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z':
		default:
			return false
		}
	}
	return true
}
