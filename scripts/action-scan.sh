#!/bin/sh
# Runs `mcpx scan` for the composite action in action.yml.
#
# It writes SARIF even when the gate fails, records whether a usable SARIF
# file exists (so the upload step can run), and exits with mcpx's own exit
# code: 0 clean, 1 a finding at or above FAIL_ON, 2 an error (no configs, a
# server that could not be scanned), 130 interrupted.
#
# Environment: SCAN_PATHS (space or newline separated, empty = auto-discover),
# FAIL_ON, SARIF_FILE, BASELINE (optional), GITHUB_OUTPUT (optional),
# GITHUB_STEP_SUMMARY (optional), RUNNER_TEMP (optional).
set -u

: "${SARIF_FILE:?SARIF_FILE is required}"
FAIL_ON="${FAIL_ON:-high}"

md_file=""
if [ -n "${GITHUB_STEP_SUMMARY:-}" ] && [ -n "${RUNNER_TEMP:-}" ]; then
	md_file="$RUNNER_TEMP/mcpx.md"
	rm -f "$md_file"
fi

# Paths come from the workflow, so split on whitespace only; never glob.
set -f
# shellcheck disable=SC2086 # word splitting is the point
set -- ${SCAN_PATHS:-}
set +f

run_scan() {
	if [ -n "${BASELINE:-}" ] && [ -n "$md_file" ]; then
		mcpx scan --format sarif --fail-on "$FAIL_ON" --baseline "$BASELINE" --markdown-out "$md_file" "$@"
	elif [ -n "${BASELINE:-}" ]; then
		mcpx scan --format sarif --fail-on "$FAIL_ON" --baseline "$BASELINE" "$@"
	elif [ -n "$md_file" ]; then
		mcpx scan --format sarif --fail-on "$FAIL_ON" --markdown-out "$md_file" "$@"
	else
		mcpx scan --format sarif --fail-on "$FAIL_ON" "$@"
	fi
}

# "--" ends flag parsing, so a path that starts with "-" is never a flag.
if [ $# -gt 0 ]; then
	run_scan -- "$@" >"$SARIF_FILE"
else
	run_scan >"$SARIF_FILE"
fi
code=$?

if [ -n "$md_file" ] && [ -s "$md_file" ]; then
	cat "$md_file" >>"$GITHUB_STEP_SUMMARY"
fi

if [ -s "$SARIF_FILE" ]; then
	has_sarif=true
else
	has_sarif=false
fi
if [ -n "${GITHUB_OUTPUT:-}" ]; then
	{
		echo "sarif=$has_sarif"
		echo "exit-code=$code"
	} >>"$GITHUB_OUTPUT"
fi
exit "$code"
