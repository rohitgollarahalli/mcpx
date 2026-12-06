package proxy

import "testing"

func TestMethodKeyIsString(t *testing.T) {
	tests := []struct {
		body string
		want bool
	}{
		{`{"method":"ping"}`, true},
		{`{}`, true},
		{`null`, true},
		{`{"method":null}`, false},
		{`{"method":""}`, false},
		{`{"method":5}`, false},
		{`{"method":true}`, false},
		{`{"method":[]}`, false},
		{`{"method":{}}`, false},
		{`{"method" : null }`, false},
		{`{"method":"ping"}`, true},
	}
	for _, tc := range tests {
		if got := methodKeyIsString([]byte(tc.body)); got != tc.want {
			t.Errorf("methodKeyIsString(%s) = %v, want %v", tc.body, got, tc.want)
		}
	}
}
