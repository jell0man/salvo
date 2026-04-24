package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ── Report Helpers ──────────────────────────────────────────────────────────

// groupByCategory buckets results by Task.Category, preserving per-category order.
func groupByCategory(results []Result) map[string][]Result {
	grouped := map[string][]Result{}
	for _, r := range results {
		grouped[r.Task.Category] = append(grouped[r.Task.Category], r)
	}
	return grouped
}

// countResults totals the pass/fail/no-data counts and accumulated duration.
func countResults(results []Result) (passed, failed, nodata int, total time.Duration) {
	for _, r := range results {
		total += r.Elapsed
		if r.NoData {
			nodata++
		} else if r.Success {
			passed++
		} else {
			failed++
		}
	}
	return
}

// ── Top-Level Dispatch ──────────────────────────────────────────────────────

func writeReport(results []Result, cfg Config) {
	printTerminalReport(results, cfg)
	writePlainReport(results, cfg)
}

// ── Terminal Report (WinPEAS-style) ─────────────────────────────────────────

func printTerminalReport(results []Result, cfg Config) {
	fmt.Println()

	grouped := groupByCategory(results)

	for _, cat := range categoryOrder {
		catResults, exists := grouped[cat]
		if !exists {
			continue
		}

		meta := categoryMeta[cat]
		fmt.Println(sectionHeader(meta.Title, meta.Color))

		var noDataNames []string
		for _, r := range catResults {
			if r.NoData {
				noDataNames = append(noDataNames, r.Task.Name)
				continue
			}

			status := BrightGrn + "✓" + Reset
			if !r.Success {
				status = BrightRed + "✗" + Reset
			}

			fmt.Println(subHeader(fmt.Sprintf("%s %s %s %s",
				status,
				colorProto(r.Task.Protocol),
				r.Task.Name,
				dim(fmt.Sprintf("(%.1fs)", r.Elapsed.Seconds())))))

			if !r.Success {
				fmt.Printf("  %s  %s\n", BrightRed+"│"+Reset, Red+r.Err+Reset)
				continue
			}

			cleanPlain, _ := cleanNXCOutput(r.Output)
			stripped := stripBoilerplate(cleanPlain)
			if stripped == "" {
				fmt.Printf("  %s  %s\n", Dim+"│"+Reset, dim("(no output)"))
				continue
			}

			for _, line := range strings.Split(stripped, "\n") {
				colored := colorizeStatusMarkers(line)
				highlighted := highlightFindings(colored)
				fmt.Printf("  %s  %s\n", Dim+"│"+Reset, highlighted)
			}
		}

		if len(noDataNames) > 0 {
			fmt.Printf("\n  %s %s %s\n",
				BrightYlw+"○"+Reset,
				dim(fmt.Sprintf("%d tasks returned no data:", len(noDataNames))),
				dim(strings.Join(noDataNames, ", ")))
		}
	}

	// ── Footer summary ──
	fmt.Println(sectionHeader("SUMMARY", White))
	fmt.Println()

	passed, failed, nodata, totalDur := countResults(results)

	nodataStr := ""
	if nodata > 0 {
		nodataStr = fmt.Sprintf("  %s%d no data%s", BrightYlw, nodata, Reset)
	}

	fmt.Printf("  %s  %s%s  %s\n\n",
		fmt.Sprintf("%s%d passed%s", BrightGrn, passed, Reset),
		fmt.Sprintf("%s%d failed%s", BrightRed, failed, Reset),
		nodataStr,
		dim(fmt.Sprintf("(%s total)", totalDur.Round(time.Second))))

	fmt.Printf("  %s ", dim("Protocols:"))
	for _, proto := range allProtocols {
		if cfg.ProtoAlive[proto] {
			fmt.Printf("%s ", colorProto(proto))
		} else {
			fmt.Printf("%s ", Dim+strings.ToUpper(proto)+Reset)
		}
	}
	fmt.Println()

	fmt.Printf("  %s %s\n", dim("Output:"), Bold+cfg.OutDir+"/"+Reset)
	fmt.Printf("  %s %s\n", dim("Report:"), Bold+cfg.OutDir+"/report.txt"+Reset)
	fmt.Println()
}

// highlightFindings colorizes security-relevant items in output lines.
// Order matters: admin > cred > delegation > vuln > adcs > av > share.
func highlightFindings(line string) string {
	lower := strings.ToLower(line)

	if strings.Contains(lower, "admin") ||
		strings.Contains(lower, "domain admins") ||
		strings.Contains(lower, "enterprise admins") {
		return BrightYlw + line + Reset
	}

	if strings.Contains(line, ":::") || // NTLM hash
		strings.Contains(lower, "password") ||
		strings.Contains(lower, "cleartext") ||
		strings.Contains(lower, "laps") {
		return BrightRed + Bold + line + Reset
	}

	if strings.Contains(line, "[+]") {
		return line // already colorized upstream
	}

	if strings.Contains(lower, "delegation") ||
		strings.Contains(lower, "unconstrained") ||
		strings.Contains(lower, "constrained") {
		return BrightYlw + line + Reset
	}

	if strings.Contains(lower, "vulnerable") ||
		strings.Contains(lower, "vuln") ||
		strings.Contains(lower, "ms17-010") ||
		strings.Contains(lower, "zerologon") ||
		strings.Contains(lower, "petitpotam") ||
		strings.Contains(lower, "printnightmare") ||
		strings.Contains(lower, "nopac") {
		return Bold + BrightRed + line + Reset
	}

	if strings.Contains(lower, "adcs") ||
		strings.Contains(lower, "certificate") ||
		strings.Contains(lower, "esc") {
		return BrightMag + line + Reset
	}

	if strings.Contains(lower, "defender") ||
		strings.Contains(lower, "crowdstrike") ||
		strings.Contains(lower, "sentinel") ||
		strings.Contains(lower, "carbon black") ||
		strings.Contains(lower, "symantec") ||
		strings.Contains(lower, "sophos") ||
		strings.Contains(lower, "antivirus") {
		return BrightYlw + line + Reset
	}

	if strings.Contains(line, "READ") || strings.Contains(line, "WRITE") {
		return BrightCyn + line + Reset
	}

	return line
}

// ── Plain Report File ───────────────────────────────────────────────────────

func writePlainReport(results []Result, cfg Config) {
	reportPath := filepath.Join(cfg.OutDir, "report.txt")

	var sb strings.Builder
	sb.WriteString("╔══════════════════════════════════════════════════════════╗\n")
	sb.WriteString("║                  Salvo Run Report                     ║\n")
	sb.WriteString("╚══════════════════════════════════════════════════════════╝\n\n")

	sb.WriteString(fmt.Sprintf("Target:  %s\n", cfg.Target))
	sb.WriteString(fmt.Sprintf("Domain:  %s\n", cfg.Domain))
	sb.WriteString(fmt.Sprintf("User:    %s\n", cfg.User))
	sb.WriteString(fmt.Sprintf("Time:    %s\n\n", time.Now().Format(time.RFC3339)))

	sb.WriteString("Protocol Auth:\n")
	for _, proto := range allProtocols {
		status := "  ✗"
		if cfg.ProtoAlive[proto] {
			status = "  ●"
		}
		sb.WriteString(fmt.Sprintf("  %s %-6s\n", status, strings.ToUpper(proto)))
	}
	sb.WriteString("\n")

	grouped := groupByCategory(results)

	for _, cat := range categoryOrder {
		catResults, exists := grouped[cat]
		if !exists {
			continue
		}
		title := categoryMeta[cat].Title
		sb.WriteString("╔══════════════════════════════════════════════════════════╗\n")
		sb.WriteString(fmt.Sprintf("║  %-54s  ║\n", title))
		sb.WriteString("╚══════════════════════════════════════════════════════════╝\n\n")

		var noDataNames []string
		for _, r := range catResults {
			if r.NoData {
				noDataNames = append(noDataNames, r.Task.Name)
				continue
			}

			status := "✓"
			if !r.Success {
				status = "✗"
			}
			sb.WriteString(fmt.Sprintf("╠══ %s  [%s] %s (%.1fs)\n",
				status, strings.ToUpper(r.Task.Protocol), r.Task.Name, r.Elapsed.Seconds()))

			if !r.Success {
				sb.WriteString(fmt.Sprintf("│   Error: %s\n\n", r.Err))
				continue
			}

			cleanPlain, _ := cleanNXCOutput(r.Output)
			stripped := stripBoilerplate(cleanPlain)
			if stripped == "" {
				sb.WriteString("│   (no output)\n\n")
				continue
			}
			for _, line := range strings.Split(stripped, "\n") {
				sb.WriteString(fmt.Sprintf("│   %s\n", line))
			}
			sb.WriteString("\n")
		}

		if len(noDataNames) > 0 {
			sb.WriteString(fmt.Sprintf("  ○ %d tasks returned no data: %s\n\n",
				len(noDataNames), strings.Join(noDataNames, ", ")))
		}
	}

	passed, failed, nodata, totalDur := countResults(results)

	sb.WriteString("\n═══════════════════════════════════════════════════════════\n")
	sb.WriteString(fmt.Sprintf("Total: %d | Passed: %d | Failed: %d | No Data: %d | Duration: %s\n",
		len(results), passed, failed, nodata, totalDur.Round(time.Second)))
	sb.WriteString("═══════════════════════════════════════════════════════════\n")

	os.WriteFile(reportPath, []byte(sb.String()), 0640)
}
