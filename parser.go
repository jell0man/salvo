package main

import (
	"bufio"
	"fmt"
	"regexp"
	"strings"
)

// ── AD Error Codes ──────────────────────────────────────────────────────────

var adErrorCodes = map[string]string{
	"data 525":      "User not found",
	"data 52e":      "Invalid credentials",
	"data 530":      "Not permitted to logon at this time",
	"data 531":      "Not permitted to logon from this workstation",
	"data 532":      "Password expired",
	"data 533":      "Account disabled",
	"data 701":      "Account expired",
	"data 773":      "User must reset password",
	"data 775":      "Account locked out",
	"data 80090346": "Channel binding mismatch (LDAPS CBT)",
}

// parseADError detects AD-specific authentication errors in nxc output.
// Only checks for real AD error codes -- connection-level issues are handled
// separately by parseConnError (used in preflight only).
func parseADError(output string) string {
	lower := strings.ToLower(output)
	for code, msg := range adErrorCodes {
		if strings.Contains(lower, code) {
			return fmt.Sprintf("AD error %s: %s", code, msg)
		}
	}
	if strings.Contains(lower, "ldapsessionerror") && !strings.Contains(output, "[+]") {
		return "LDAP session error (check credentials/domain)"
	}
	return ""
}

// parseConnError detects connection-level errors. Used for preflight probes only,
// NOT for task results (where nxc often embeds "timed out" in sub-operation errors
// even when the command itself ran fine).
func parseConnError(output string) string {
	lower := strings.ToLower(output)
	if strings.Contains(lower, "connection refused") {
		return "Connection refused"
	}
	if strings.Contains(lower, "timed out") || strings.Contains(lower, "timeout") {
		return "Connection timed out"
	}
	if strings.Contains(lower, "name_not_resolved") || strings.Contains(lower, "getaddrinfo") {
		return "Host not resolved"
	}
	return ""
}

// ── Output Cleaning ─────────────────────────────────────────────────────────

// nxcStripRe matches the repeated "PROTO <ip> <port> <host>" prefix on every nxc line.
// Also matches module-name prefixes like "GPP_PASS...  10.x.x.x  445  DC01  "
var nxcStripRe = regexp.MustCompile(`(?i)^[A-Z][A-Z0-9_]+\.{0,3}\s+[\d\.]+\s+\d+\s+\S+\s+`)

// nxcStatusRe matches [*] [+] [-] [!] status markers.
var nxcStatusRe = regexp.MustCompile(`\[([+\-*!])\]`)

// nxcBoilerplateRe matches standard nxc auth/banner lines that contain no real data.
var nxcBoilerplateRe = regexp.MustCompile(`(?i)^\[([+*\-])\]\s*(Windows\s+\d|.*\\.*:.*[!@#$%]|.*\(name:|.*\(domain:)`)

// colorizeStatusMarkers replaces [+]/[-]/[!]/[*] markers with colored variants.
func colorizeStatusMarkers(line string) string {
	return nxcStatusRe.ReplaceAllStringFunc(line, func(m string) string {
		switch {
		case strings.Contains(m, "+"):
			return BrightGrn + m + Reset
		case strings.Contains(m, "-"):
			return BrightRed + m + Reset
		case strings.Contains(m, "!"):
			return BrightYlw + m + Reset
		case strings.Contains(m, "*"):
			return BrightBlu + m + Reset
		}
		return m
	})
}

// cleanNXCOutput strips the repeated protocol/host prefix from every nxc line,
// colorizes status markers, and removes blank/duplicate lines.
func cleanNXCOutput(raw string) (cleaned string, colorized string) {
	scanner := bufio.NewScanner(strings.NewReader(raw))
	seen := map[string]bool{}
	var plainLines []string
	var colorLines []string

	for scanner.Scan() {
		line := scanner.Text()

		stripped := nxcStripRe.ReplaceAllString(line, "")
		stripped = strings.TrimSpace(stripped)

		if stripped == "" {
			continue
		}

		if seen[stripped] {
			continue
		}
		seen[stripped] = true

		plainLines = append(plainLines, stripped)
		colorLines = append(colorLines, colorizeStatusMarkers(stripped))
	}

	return strings.Join(plainLines, "\n"), strings.Join(colorLines, "\n")
}

// isBoilerplateLine returns true if the line is a standard nxc banner/auth line
// that carries no real data (e.g. "[*] Windows 10...", "[+] domain\user:pass").
func isBoilerplateLine(line string) bool {
	if strings.HasPrefix(line, "[*]") {
		lower := strings.ToLower(line)
		if strings.Contains(lower, "windows") ||
			strings.Contains(lower, "(name:") ||
			strings.Contains(lower, "(domain:") ||
			strings.Contains(lower, "enumerat") {
			return true
		}
	}
	if strings.HasPrefix(line, "[+]") {
		rest := line[4:]
		if strings.Contains(rest, "\\") && strings.Count(rest, ":") <= 1 && !strings.Contains(rest, ":::") {
			return true
		}
	}
	return false
}

// isErrorLine returns true if the line is an error/access-denied/traceback line.
func isErrorLine(line string) bool {
	lower := strings.ToLower(line)
	if strings.HasPrefix(line, "[-]") ||
		strings.Contains(lower, "access_denied") ||
		strings.Contains(lower, "access denied") ||
		strings.Contains(lower, "rpc_s_access_denied") ||
		strings.Contains(lower, "status_access_denied") ||
		strings.Contains(lower, "error") && (strings.Contains(lower, "denied") || strings.Contains(lower, "failed")) {
		return true
	}
	// Python tracebacks (nxc module crashes)
	if strings.HasPrefix(line, "Traceback") ||
		strings.HasPrefix(line, "╭") || strings.HasPrefix(line, "│") || strings.HasPrefix(line, "╰") ||
		strings.HasPrefix(line, "❱") ||
		strings.Contains(lower, "exception") && strings.Contains(lower, "calling") ||
		strings.HasSuffix(line, "Error") ||
		strings.Contains(lower, "sessionerror:") ||
		strings.Contains(lower, "kerberoserror:") ||
		strings.HasPrefix(line, "KRB_") {
		return true
	}
	return false
}

// stripBoilerplate removes banner/auth/error lines from cleaned nxc output,
// returning only meaningful data lines.
func stripBoilerplate(cleaned string) string {
	var lines []string
	for _, line := range strings.Split(cleaned, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || isBoilerplateLine(trimmed) || isErrorLine(trimmed) {
			continue
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

// validateOutput checks if the cleaned output has meaningful data beyond
// the standard nxc auth/connection banner. Returns (hasData, dataLineCount, hasErrors).
// hasErrors is true when the only "data" is error/access-denied lines.
func validateOutput(raw string) (hasData bool, dataCount int, hasErrors bool) {
	cleaned, _ := cleanNXCOutput(raw)
	if cleaned == "" {
		return false, 0, false
	}

	dataLines := 0
	errorLines := 0
	for _, line := range strings.Split(cleaned, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		if isBoilerplateLine(line) {
			continue
		}

		if isErrorLine(line) {
			errorLines++
			continue
		}

		dataLines++
	}

	if dataLines > 0 {
		return true, dataLines, false
	}
	if errorLines > 0 {
		return false, 0, true
	}
	return false, 0, false
}
