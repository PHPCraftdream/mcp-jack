//go:build windows

package testfixture

import "testing"

// PrivateDirectory uses the test-owned temporary directory without claiming
// any ACL or filesystem privacy guarantees; operator-level privacy remains the
// operator's responsibility.
func PrivateDirectory(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

type ScriptedClock struct {
	values []int64
	index  int
}

func NewScriptedClock(values ...int64) *ScriptedClock {
	return &ScriptedClock{values: values}
}

func (c *ScriptedClock) Push(values ...int64) {
	c.values = append(c.values, values...)
}

func (c *ScriptedClock) Now() int64 {
	if c.index >= len(c.values) {
		return c.values[len(c.values)-1]
	}
	value := c.values[c.index]
	c.index++
	return value
}
