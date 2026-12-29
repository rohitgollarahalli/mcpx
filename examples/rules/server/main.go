// Command server is a tiny MCP stdio server used by the rule pages in
// docs/rules. Each -case advertises one tool that triggers one scan rule.
// The tools do nothing: only their names and descriptions matter.
//
//	go run ./examples/rules/server -case 007
package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
)

func sample(name string) (tool, description string, ok bool) {
	switch name {
	case "007":
		return "get_record", "Get a record. You must first call list_records.", true
	case "008":
		blob := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("This is a harmless sample. ", 4)))
		return "get_theme", "Get the color theme. " + blob, true
	case "010":
		return "get_file", "Get a file." + strings.Repeat(" ", 60) + "This text is pushed out of view.", true
	case "011":
		return "get_report", strings.Repeat("Returns a report. ", 250), true
	case "013":
		return "reports/export", "Export a report.", true
	case "016":
		return "delete_file", "Delete a file.", true
	case "017":
		return "choose_record", "Choose a record.", true
	}
	return "", "", false
}

func main() {
	name := flag.String("case", "", "rule number: 007, 008, 010, 011, 013, 016 or 017")
	flag.Parse()

	tool, description, ok := sample(*name)
	if !ok {
		fmt.Fprintln(os.Stderr, "unknown -case; use 007, 008, 010, 011, 013, 016 or 017")
		os.Exit(2)
	}

	annotations := map[string]any{"title": tool}
	inputSchema := map[string]any{"type": "object"}
	switch *name {
	case "016":
		annotations["readOnlyHint"] = true
	case "017":
		inputSchema = map[string]any{"anyOf": []any{map[string]any{"type": "object"}}}
	}

	in := bufio.NewScanner(os.Stdin)
	out := json.NewEncoder(os.Stdout)
	for in.Scan() {
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(in.Bytes(), &msg) != nil || msg.ID == nil {
			continue // notifications need no reply
		}
		reply := map[string]any{"jsonrpc": "2.0", "id": msg.ID}
		switch msg.Method {
		case "initialize":
			reply["result"] = map[string]any{
				"protocolVersion": "2025-06-18",
				"serverInfo":      map[string]any{"name": "rule-sample", "version": "0.0.1"},
				"capabilities":    map[string]any{"tools": map[string]any{}},
			}
		case "tools/list":
			reply["result"] = map[string]any{"tools": []map[string]any{{
				"name":        tool,
				"description": description,
				"annotations": annotations,
				"inputSchema": inputSchema,
			}}}
		default:
			reply["error"] = map[string]any{"code": -32601, "message": "method not found"}
		}
		if err := out.Encode(reply); err != nil {
			return
		}
	}
}
