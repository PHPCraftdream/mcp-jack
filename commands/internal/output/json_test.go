package output

import "testing"

func TestLineKeepsOrderAndEscapesOnlyWhatSection3Names(t *testing.T) {
	seven := int64(7)
	got := string(Line(Object{
		{"z", "\"\\\b\t\n\f\r\x00\x1f"},
		{"a", "<>&\u2028\u2029\x7f é🙂"},
		{"n", nil}, {"p", (*int64)(nil)}, {"q", &seven}, {"u", uint64(1<<64 - 1)}, {"i", int64(-1)},
		{"l", []Object{}}, {"b", []Object{{{"t", true}}}},
	}))
	want := `{"z":"\"\\\b\t\n\f\r\u0000\u001f","a":"<>&` + "\u2028\u2029\x7f é🙂" + `","n":null,"p":null,"q":7,"u":18446744073709551615,"i":-1,"l":[],"b":[{"t":true}]}` + "\n"
	if got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}
