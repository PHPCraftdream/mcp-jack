//go:build (!linux && !windows) || android

package testfixture

import "testing"

// PrivateDirectory uses a test-owned temporary directory; privacy is operator-owned.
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
