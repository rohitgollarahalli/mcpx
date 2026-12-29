package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadOpenAPISpecRejectsMultiDocumentYAML(t *testing.T) {
	dir := t.TempDir()
	specPath := filepath.Join(dir, "multi.yaml")
	content := "openapi: \"3.0.3\"\ninfo:\n  title: First\n  version: \"1.0\"\npaths:\n  /ping:\n    get:\n      operationId: ping\n      responses:\n        \"200\":\n          description: ok\n---\nopenapi: \"3.0.3\"\ninfo:\n  title: Second\n  version: \"1.0\"\npaths:\n  /pong:\n    get:\n      operationId: pong\n      responses:\n        \"200\":\n          description: ok\n"
	if err := os.WriteFile(specPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := loadOpenAPISpec(specPath, specFetchOptions{})
	if err == nil {
		t.Fatal("loadOpenAPISpec accepted multi-document YAML spec, want error")
	}
	if !errors.Is(err, errMultiDocument) {
		t.Fatalf("loadOpenAPISpec error = %v, want errors.Is(_, errMultiDocument)", err)
	}
}

func TestLoadOpenAPISpecAllowsEmptyTrailingDocument(t *testing.T) {
	dir := t.TempDir()
	specPath := filepath.Join(dir, "trailing.yaml")
	content := "openapi: \"3.0.3\"\ninfo:\n  title: Single\n  version: \"1.0\"\npaths:\n  /ping:\n    get:\n      operationId: ping\n      responses:\n        \"200\":\n          description: ok\n---\n# trailing empty document comment\n"
	if err := os.WriteFile(specPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	spec, err := loadOpenAPISpec(specPath, specFetchOptions{})
	if err != nil {
		t.Fatalf("loadOpenAPISpec with empty trailing document failed: %v", err)
	}
	if spec == nil {
		t.Fatal("loadOpenAPISpec returned nil spec")
	}
}
