package mcp

import "testing"

func TestCheckNoFoldedKeys(t *testing.T) {
	for _, c := range []struct {
		in  string
		bad bool
	}{
		{`{"path":"a"}`, false},
		{`{"path":"a","other":1}`, false},
		{`{}`, false},
		{`{"path":"a","Path":"b"}`, true},
		{`{"PATH":"a","x":1,"path":"b"}`, true},
		{`{"é":1,"É":2}`, true},
		{`{"o":{"a":1,"A":2}}`, false}, // only top-level keys are compared
		{`null`, false},
		{`[1]`, false},
		{`{bad`, false},
	} {
		err := CheckNoFoldedKeys([]byte(c.in))
		if (err != nil) != c.bad {
			t.Errorf("CheckNoFoldedKeys(%s) = %v, want error=%v", c.in, err, c.bad)
		}
	}
}
