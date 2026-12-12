package config

import (
	"strings"
	"testing"
)

// A URL with a key in it is not repeated in the error of a bad tls block.
func TestTLSURLErrorHasNoSecrets(t *testing.T) {
	c := &Config{Listen: ":8080", Servers: []ServerConfig{{Name: "s", URL: "http://u:SECRET-IN-URL@h.example/mcp?k=SECRET-IN-URL", Transport: "http", TLS: &BackendTLSConfig{}}}}
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "tls requires an https:// url") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "SECRET-IN-URL") {
		t.Errorf("error leaks the URL secret: %v", err)
	}
}
