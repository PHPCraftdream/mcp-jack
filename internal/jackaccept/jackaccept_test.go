package jackaccept

import "testing"

func TestAcceptsS1(t *testing.T) {
	for _, tc := range []struct {
		values []string
		want   bool
	}{
		{nil, false},
		{[]string{"s1"}, true},
		{[]string{"s1,s2"}, true},
		{[]string{" s1 , s2 "}, true},
		{[]string{"s2, s1"}, true},
		{[]string{"legacy, s1"}, true},
		{[]string{"S1"}, false},
		{[]string{"s10"}, false},
		{[]string{"s1;param=x"}, false},
		{[]string{"s1\t"}, false},
		{[]string{"s1\n"}, false},
		{[]string{"s1,,s2"}, false},
		{[]string{"s1,"}, false},
		{[]string{",s1"}, false},
		{[]string{"s1 s2"}, false},
		{[]string{""}, false},
		{[]string{" "}, false},
		{[]string{"future-token"}, false},
		{[]string{"s2", "s1"}, true},
		{[]string{"s2", "S1"}, false},
		{[]string{"bad\tline", "s1"}, true},
		{[]string{"s1,bad\t"}, false},
	} {
		if got := AcceptsS1(tc.values); got != tc.want {
			t.Errorf("AcceptsS1(%q) = %v, want %v", tc.values, got, tc.want)
		}
	}
}
