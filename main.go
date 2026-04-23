package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ── ANSI Colors & Cursor ────────────────────────────────────────────────────
const (
	Reset     = "\033[0m"
	Bold      = "\033[1m"
	Dim       = "\033[2m"
	Red       = "\033[31m"
	Green     = "\033[32m"
	Yellow    = "\033[33m"
	Blue      = "\033[34m"
	Magenta   = "\033[35m"
	Cyan      = "\033[36m"
	White     = "\033[37m"
	BrightRed = "\033[91m"
	BrightGrn = "\033[92m"
	BrightYlw = "\033[93m"
	BrightBlu = "\033[94m"
	BrightMag = "\033[95m"
	BrightCyn = "\033[96m"

	ClearLine = "\033[2K"
	HideCur   = "\033[?25l"
	ShowCur   = "\033[?25h"
)

var spinFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// ── Color Helpers ───────────────────────────────────────────────────────────

func colorProto(proto string) string {
	switch proto {
	case "smb":
		return Bold + BrightRed + "SMB" + Reset
	case "ldap":
		return Bold + BrightCyn + "LDAP" + Reset
	case "mssql":
		return Bold + BrightYlw + "MSSQL" + Reset
	case "winrm":
		return Bold + BrightMag + "WINRM" + Reset
	case "wmi":
		return Bold + Magenta + "WMI" + Reset
	case "rdp":
		return Bold + BrightBlu + "RDP" + Reset
	case "ssh":
		return Bold + Green + "SSH" + Reset
	case "ftp":
		return Bold + Yellow + "FTP" + Reset
	case "vnc":
		return Bold + Cyan + "VNC" + Reset
	case "nfs":
		return Bold + Blue + "NFS" + Reset
	default:
		return Bold + White + strings.ToUpper(proto) + Reset
	}
}

func colorCat(cat string) string {
	switch cat {
	case "enum":
		return BrightBlu + cat + Reset
	case "secrets":
		return BrightRed + cat + Reset
	case "kerberos":
		return BrightYlw + cat + Reset
	case "spray":
		return BrightMag + cat + Reset
	case "modules":
		return BrightCyn + cat + Reset
	case "vulns":
		return Bold + BrightRed + cat + Reset
	default:
		return cat
	}
}

func info(msg string) string { return BrightBlu + "[*] " + Reset + msg }
func warn(msg string) string { return BrightYlw + "[!] " + Reset + msg }
func dim(msg string) string  { return Dim + msg + Reset }
func bold(msg string) string { return Bold + msg + Reset }
func label(l, v string) string {
	return Dim + l + Reset + " " + Bold + v + Reset
}

// ── Types ───────────────────────────────────────────────────────────────────

type Config struct {
	Target       string
	Domain       string
	User         string
	UserFile     string
	Pass         string
	PassFile     string
	Hash         string
	SID          string
	OutDir       string
	Timeout      int
	Category     string
	LocalAuth    bool
	Kerberos     bool
	KCache       bool
	ProtoAlive   map[string]bool
	AvailModules map[string]map[string]bool // protocol -> set of module names
}

type Task struct {
	Name       string
	Category   string
	Protocol   string
	Module     string // if this task uses -M <module>, store the module name here
	Command    string
	Args       []string
	OutFile    string
	PipeStdin  string // optional string to feed to stdin
	TimeoutSec int    // per-task timeout override (0 = use global)
}

type Result struct {
	Task      Task
	Success   bool
	NoData    bool // auth succeeded but no meaningful output (e.g. SAM dump with no admin privs)
	ClockSkew bool // Kerberos clock skew error (module-level, not necessarily system-level)
	Output    string
	Err       string
	Elapsed   time.Duration
	Skipped   bool
}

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

// cleanNXCOutput strips the repeated protocol/host prefix from every nxc line,
// colorizes status markers, and removes blank/duplicate lines.
func cleanNXCOutput(raw string) (cleaned string, colorized string) {
	scanner := bufio.NewScanner(strings.NewReader(raw))
	seen := map[string]bool{}
	var plainLines []string
	var colorLines []string

	for scanner.Scan() {
		line := scanner.Text()

		// Strip the "SMB  10.x.x.x  445  DC01  " prefix
		stripped := nxcStripRe.ReplaceAllString(line, "")
		stripped = strings.TrimSpace(stripped)

		if stripped == "" {
			continue
		}

		// Skip exact duplicate lines
		if seen[stripped] {
			continue
		}
		seen[stripped] = true

		plainLines = append(plainLines, stripped)

		// Colorize status markers
		colored := nxcStatusRe.ReplaceAllStringFunc(stripped, func(m string) string {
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
		colorLines = append(colorLines, colored)
	}

	return strings.Join(plainLines, "\n"), strings.Join(colorLines, "\n")
}

// nxcBoilerplateRe matches standard nxc auth/banner lines that contain no real data.
var nxcBoilerplateRe = regexp.MustCompile(`(?i)^\[([+*\-])\]\s*(Windows\s+\d|.*\\.*:.*[!@#$%]|.*\(name:|.*\(domain:)`)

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

// ── Banner ──────────────────────────────────────────────────────────────────

func printBanner() {
	fmt.Print(BrightCyn + `
     ███████╗ █████╗ ██╗    ██╗   ██╗ ██████╗
     ██╔════╝██╔══██╗██║    ██║   ██║██╔═══██╗
     ███████╗███████║██║    ██║   ██║██║   ██║
     ╚════██║██╔══██║██║    ╚██╗ ██╔╝██║   ██║
     ███████║██║  ██║███████╗╚████╔╝ ╚██████╔╝
     ╚══════╝╚═╝  ╚═╝╚══════╝ ╚═══╝   ╚═════╝
` + Reset + Dim + `     NetExec Automation Wrapper  ` + Reset + BrightCyn + Dim + "v1.0" + Reset + "\n\n")
}

// ── Section Headers (WinPEAS-style) ─────────────────────────────────────────

func sectionHeader(title string, color string) string {
	width := 60
	pad := width - len(title) - 4
	if pad < 2 {
		pad = 2
	}
	left := pad / 2
	right := pad - left
	return fmt.Sprintf("\n%s╔%s╗%s\n%s║%s %s %s║%s\n%s╚%s╝%s",
		color, strings.Repeat("═", width-2), Reset,
		color, strings.Repeat(" ", left), Bold+title+Reset+color, strings.Repeat(" ", right), Reset,
		color, strings.Repeat("═", width-2), Reset)
}

func subHeader(title string) string {
	return fmt.Sprintf("\n  %s%s%s %s", BrightCyn, "╠══", Reset, Bold+title+Reset)
}

// ── Main ────────────────────────────────────────────────────────────────────

func main() {
	cfg := parseFlags()

	if cfg.Target == "" {
		fmt.Fprintln(os.Stderr, BrightRed+"[-] "+Reset+"target (-t) is required")
		flag.Usage()
		os.Exit(1)
	}
	if cfg.User == "" && cfg.UserFile == "" {
		fmt.Fprintln(os.Stderr, BrightRed+"[-] "+Reset+"user (-u) or user file (-U) is required")
		flag.Usage()
		os.Exit(1)
	}
	if cfg.Pass == "" && cfg.PassFile == "" && cfg.Hash == "" && !cfg.KCache {
		fmt.Fprintln(os.Stderr, BrightRed+"[-] "+Reset+"password (-p), password file (-P), hash (-H), or --use-kcache is required")
		flag.Usage()
		os.Exit(1)
	}

	if err := os.MkdirAll(cfg.OutDir, 0750); err != nil {
		fmt.Fprintf(os.Stderr, "%s%v\n", BrightRed+"[-] "+Reset, err)
		os.Exit(1)
	}

	printBanner()

	fmt.Println(dim("  ─────────────────────────────────────────"))
	fmt.Printf("  %s\n", label("Target :", cfg.Target))
	if cfg.Domain != "" {
		fmt.Printf("  %s\n", label("Domain :", cfg.Domain))
	}
	if cfg.User != "" {
		fmt.Printf("  %s\n", label("User   :", cfg.User))
	} else {
		fmt.Printf("  %s\n", label("Users  :", cfg.UserFile))
	}
	authMethod := "password"
	if cfg.Hash != "" {
		authMethod = "NTLM hash"
	} else if cfg.KCache {
		authMethod = "Kerberos ccache"
	} else if cfg.Kerberos {
		authMethod = "Kerberos"
	}
	fmt.Printf("  %s\n", label("Auth   :", authMethod))
	fmt.Printf("  %s\n", label("Output :", cfg.OutDir))
	fmt.Printf("  %s\n", label("Timeout:", fmt.Sprintf("%ds", cfg.Timeout)))
	fmt.Println(dim("  ─────────────────────────────────────────"))

	// Pre-flight
	cfg.ProtoAlive = preflight(cfg)

	anyAlive := false
	for _, alive := range cfg.ProtoAlive {
		if alive {
			anyAlive = true
			break
		}
	}
	if !anyAlive {
		fmt.Println()
		fmt.Println(warn("No protocols authenticated successfully. Continuing anyway..."))
	}

	// Discover available modules per protocol
	cfg.AvailModules = discoverModules(cfg)

	tasks := buildTasks(cfg)

	// Filter out module tasks where the module isn't installed
	if cfg.AvailModules != nil {
		filtered := []Task{}
		for _, t := range tasks {
			if t.Module != "" && !moduleAvailable(cfg, t.Protocol, t.Module) {
				fmt.Printf("  %s  %s %s %s\n",
					Dim+"~"+Reset,
					colorProto(t.Protocol),
					dim(t.Name),
					BrightYlw+"module not installed, skipping"+Reset)
				continue
			}
			filtered = append(filtered, t)
		}
		tasks = filtered
	}

	if cfg.Category != "" {
		filtered := []Task{}
		for _, t := range tasks {
			if strings.EqualFold(t.Category, cfg.Category) {
				filtered = append(filtered, t)
			}
		}
		if len(filtered) == 0 {
			fmt.Fprintf(os.Stderr, "\n%s%q\n", BrightRed+"[-] "+Reset+"no tasks matched category ", cfg.Category)
			fmt.Fprintln(os.Stderr, dim("  Available: enum, vulns, secrets, kerberos, spray, modules"))
			os.Exit(1)
		}
		tasks = filtered
	}

	fmt.Printf("\n  %s queued across ", bold(fmt.Sprintf("%d tasks", len(tasks))))
	cats := map[string]int{}
	for _, t := range tasks {
		cats[t.Category]++
	}
	catOrder := []string{"enum", "vulns", "secrets", "kerberos", "spray", "modules"}
	parts := []string{}
	for _, c := range catOrder {
		if n, ok := cats[c]; ok {
			parts = append(parts, fmt.Sprintf("%s(%d)", colorCat(c), n))
		}
	}
	fmt.Println(strings.Join(parts, " "))
	fmt.Println(dim("  ─────────────────────────────────────────"))

	results := runTasks(tasks, cfg.Timeout, cfg.OutDir)
	writeReport(results, cfg)
}

func parseFlags() Config {
	cfg := Config{}

	flag.StringVar(&cfg.Target, "t", "", "Target host/range/CIDR (required)")
	flag.StringVar(&cfg.Domain, "d", "", "Domain name")
	flag.StringVar(&cfg.User, "u", "", "Username")
	flag.StringVar(&cfg.UserFile, "U", "", "Username file (one per line)")
	flag.StringVar(&cfg.Pass, "p", "", "Password")
	flag.StringVar(&cfg.PassFile, "P", "", "Password file (one per line)")
	flag.StringVar(&cfg.Hash, "H", "", "NTLM hash")
	flag.StringVar(&cfg.SID, "sid", "", "Domain SID (for some kerberos tasks)")
	flag.StringVar(&cfg.OutDir, "o", fmt.Sprintf("salvo_%s", time.Now().Format("20060102_150405")), "Output directory")
	flag.IntVar(&cfg.Timeout, "timeout", 300, "Timeout per command in seconds")
	flag.StringVar(&cfg.Category, "c", "", "Run only a category: enum, vulns, secrets, kerberos, spray, modules")
	flag.BoolVar(&cfg.LocalAuth, "local-auth", false, "Use local authentication")
	flag.BoolVar(&cfg.Kerberos, "kerberos", false, "Use Kerberos authentication")
	flag.BoolVar(&cfg.KCache, "use-kcache", false, "Use Kerberos ccache file")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: salvo [options]\n\nNetExec automation wrapper - runs common enum/recon commands and saves output.\n\nOptions:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nCategories:\n  enum      - Users, groups, shares, sessions, RID brute, delegation, DACL, etc.\n  vulns     - ZeroLogon, PetitPotam, noPac, PrintNightmare, EternalBlue, Spooler\n  secrets   - SAM, LSA, NTDS, LAPS, gMSA\n  kerberos  - ASREProast, Kerberoast\n  spray     - Password spraying (requires user/pass files)\n  modules   - AV/EDR, GPP, WebDAV, ADCS, BloodHound, MSSQL, WiFi, etc.\n\nExamples:\n  salvo -t 10.10.10.1 -u admin -p 'Password1' -d corp.local\n  salvo -t 10.10.10.1 -u admin -p 'Password1' -d corp.local -c vulns\n  salvo -t 10.10.10.1 -u admin -H aad3b435b51404eeaad3b435b51404ee -c secrets\n  salvo -t 10.10.10.0/24 -U users.txt -P passes.txt -c spray\n")
	}

	flag.Parse()
	return cfg
}

// ── Pre-flight ──────────────────────────────────────────────────────────────

var allProtocols = []string{"smb", "ldap", "mssql", "winrm", "wmi", "ssh", "rdp", "ftp", "vnc", "nfs"}

func preflight(cfg Config) map[string]bool {
	if cfg.User == "" {
		alive := map[string]bool{}
		for _, p := range allProtocols {
			alive[p] = true
		}
		return alive
	}

	fmt.Printf("\n  %s\n\n", info("Pre-flight: probing all protocols..."))

	alive := map[string]bool{}
	var mu sync.Mutex
	var wg sync.WaitGroup

	type probeResult struct {
		protocol string
		ok       bool
		detail   string
	}

	fmt.Print(HideCur)
	for _, proto := range allProtocols {
		fmt.Printf("  %s %s  %s\n", dim("○"), colorProto(proto), dim("probing..."))
	}

	updateCh := make(chan probeResult, len(allProtocols))
	doneCh := make(chan struct{})

	go func() {
		completed := map[string]probeResult{}
		for r := range updateCh {
			completed[r.protocol] = r
			fmt.Printf("\033[%dA", len(allProtocols))
			for _, proto := range allProtocols {
				fmt.Print(ClearLine)
				if res, done := completed[proto]; done {
					if res.ok {
						fmt.Printf("  %s %s  %s\n",
							BrightGrn+"●"+Reset,
							colorProto(proto),
							BrightGrn+"authenticated"+Reset)
					} else {
						detail := res.detail
						if detail == "" {
							detail = "failed"
						}
						fmt.Printf("  %s %s  %s\n",
							BrightRed+"✗"+Reset,
							colorProto(proto),
							dim(detail))
					}
				} else {
					fmt.Printf("  %s %s  %s\n",
						BrightYlw+"◌"+Reset,
						colorProto(proto),
						dim("probing..."))
				}
			}
		}
		close(doneCh)
	}()

	for _, proto := range allProtocols {
		wg.Add(1)
		go func(p string) {
			defer wg.Done()
			args := []string{p, cfg.Target}
			args = append(args, authArgs(cfg)...)

			cmd := exec.Command("nxc", args...)
			out, err := cmd.CombinedOutput()
			output := string(out)

			r := probeResult{protocol: p}

			if adErr := parseADError(output); adErr != "" {
				r.detail = adErr
			} else if connErr := parseConnError(output); connErr != "" && !strings.Contains(output, "[+]") {
				r.detail = connErr
			} else if err != nil {
				errStr := err.Error()
				if strings.Contains(errStr, "executable file not found") {
					r.detail = "nxc not found"
				} else if strings.Contains(errStr, "exit status") {
					if strings.Contains(output, "[+]") {
						r.ok = true
					} else if parsed := parseADError(output); parsed != "" {
						r.detail = parsed
					} else {
						r.detail = "auth failed"
					}
				} else {
					r.detail = errStr
				}
			} else if strings.Contains(output, "[+]") {
				r.ok = true
			} else if strings.Contains(output, "[-]") {
				r.detail = "auth failed"
			} else {
				r.detail = "no response"
			}

			mu.Lock()
			alive[p] = r.ok
			mu.Unlock()

			updateCh <- r
		}(proto)
	}

	wg.Wait()
	close(updateCh)
	<-doneCh

	fmt.Print(ShowCur)
	return alive
}

func authArgs(cfg Config) []string {
	args := []string{}
	if cfg.User != "" {
		args = append(args, "-u", cfg.User)
	} else if cfg.UserFile != "" {
		args = append(args, "-u", cfg.UserFile)
	}

	if cfg.Hash != "" {
		args = append(args, "-H", cfg.Hash)
	} else if cfg.Pass != "" {
		args = append(args, "-p", cfg.Pass)
	} else if cfg.PassFile != "" {
		args = append(args, "-p", cfg.PassFile)
	}

	if cfg.Domain != "" {
		args = append(args, "-d", cfg.Domain)
	}
	if cfg.LocalAuth {
		args = append(args, "--local-auth")
	}
	if cfg.Kerberos {
		args = append(args, "-k")
	}
	if cfg.KCache {
		args = append(args, "--use-kcache")
	}
	return args
}

// ── Module Discovery ────────────────────────────────────────────────────────

// discoverModules runs `nxc <proto> --list-modules` for each live protocol
// and returns a map of protocol -> set of available module names.
func discoverModules(cfg Config) map[string]map[string]bool {
	result := map[string]map[string]bool{}
	var mu sync.Mutex
	var wg sync.WaitGroup

	// Only discover for protocols that are alive and have module tasks
	protos := []string{}
	for _, p := range []string{"smb", "ldap", "mssql"} {
		if cfg.ProtoAlive[p] {
			protos = append(protos, p)
		}
	}

	if len(protos) == 0 {
		return result
	}

	fmt.Printf("\n  %s\n", info("Discovering available modules..."))

	for _, proto := range protos {
		wg.Add(1)
		go func(p string) {
			defer wg.Done()
			cmd := exec.Command("nxc", p, "--list-modules")
			out, _ := cmd.CombinedOutput()

			modules := map[string]bool{}
			scanner := bufio.NewScanner(strings.NewReader(string(out)))
			for scanner.Scan() {
				line := strings.TrimSpace(scanner.Text())
				if line == "" {
					continue
				}
				fields := strings.Fields(line)
				// nxc --list-modules format:
				//   [*] module_name    Description text here...
				// Module name is after the [*] marker
				if len(fields) >= 2 && (fields[0] == "[*]" || fields[0] == "[+]" || fields[0] == "[-]") {
					name := strings.ToLower(fields[1])
					if name != "" {
						modules[name] = true
					}
				} else if len(fields) >= 1 {
					// Fallback: some versions just list names plain
					name := strings.ToLower(fields[0])
					if name != "" && !strings.HasPrefix(name, "[") && !strings.HasPrefix(name, "-") && !strings.HasPrefix(name, "=") && !strings.HasPrefix(name, "#") {
						modules[name] = true
					}
				}
			}

			mu.Lock()
			result[p] = modules
			mu.Unlock()
		}(proto)
	}

	wg.Wait()

	for _, p := range protos {
		mods := result[p]
		if len(mods) > 0 {
			fmt.Printf("    %s %s%d modules%s\n", colorProto(p), Dim, len(mods), Reset)
		} else {
			fmt.Printf("    %s %s\n", colorProto(p), dim("no modules found"))
		}
	}

	return result
}

// moduleAvailable checks if a module is available for a given protocol.
func moduleAvailable(cfg Config, proto, module string) bool {
	if cfg.AvailModules == nil {
		return true // no discovery was run, assume available
	}
	mods, exists := cfg.AvailModules[proto]
	if !exists {
		return true // protocol wasn't discovered, assume available
	}
	return mods[strings.ToLower(module)]
}

// ── Task Building ───────────────────────────────────────────────────────────

func nxcTask(name, category, outFile, protocol, target string, cfg Config, extra ...string) Task {
	args := []string{protocol, target}
	args = append(args, authArgs(cfg)...)
	args = append(args, extra...)

	// Detect module name from args
	module := ""
	for i, a := range extra {
		if a == "-M" && i+1 < len(extra) {
			module = extra[i+1]
			break
		}
	}

	return Task{
		Name:     name,
		Category: category,
		Protocol: protocol,
		Module:   module,
		Command:  "nxc",
		Args:     args,
		OutFile:  outFile,
	}
}

func protoOK(cfg Config, proto string) bool {
	if cfg.ProtoAlive == nil {
		return true
	}
	ok, exists := cfg.ProtoAlive[proto]
	return exists && ok
}

func buildTasks(cfg Config) []Task {
	t := cfg.Target
	tasks := []Task{}

	// ╔══════════════════════════════════════════════════════╗
	// ║                    ENUMERATION                       ║
	// ╚══════════════════════════════════════════════════════╝

	if protoOK(cfg, "smb") {
		tasks = append(tasks,
			nxcTask("RID Brute", "enum", "enum_rid_brute.txt", "smb", t, cfg, "--rid-brute"),
			nxcTask("SMB Shares", "enum", "enum_shares.txt", "smb", t, cfg, "--shares"),
			nxcTask("Pass Policy", "enum", "enum_pass_policy.txt", "smb", t, cfg, "--pass-pol"),
			nxcTask("Logged On Users", "enum", "enum_loggedon.txt", "smb", t, cfg, "--loggedon-users"),
			nxcTask("Local Groups", "enum", "enum_local_groups.txt", "smb", t, cfg, "--local-groups"),
			nxcTask("SMB Users", "enum", "enum_smb_users.txt", "smb", t, cfg, "--users"),
			nxcTask("Disks", "enum", "enum_disks.txt", "smb", t, cfg, "--disks"),
		)
	}
	if protoOK(cfg, "ldap") {
		tasks = append(tasks,
			nxcTask("LDAP Users & Groups", "enum", "enum_users_groups.txt", "ldap", t, cfg, "--users", "--groups"),
			nxcTask("Unconstrained Delegation", "enum", "enum_unconstrained_deleg.txt", "ldap", t, cfg, "--trusted-for-delegation"),
			nxcTask("Password Not Required", "enum", "enum_passwd_notreqd.txt", "ldap", t, cfg, "--password-not-required"),
			nxcTask("User Descriptions", "enum", "enum_user_desc.txt", "ldap", t, cfg, "-M", "get-desc-users"),
			nxcTask("LDAP Signing Check", "enum", "enum_ldap_signing.txt", "ldap", t, cfg, "-M", "ldap-checker"),
			nxcTask("AD Subnets", "enum", "enum_subnets.txt", "ldap", t, cfg, "-M", "subnets"),
			nxcTask("DACL Read", "enum", "enum_dacl.txt", "ldap", t, cfg, "-M", "daclread"),
			nxcTask("Group Membership", "enum", "enum_groupmembership.txt", "ldap", t, cfg, "-M", "groupmembership"),
		)
	}

	// ╔══════════════════════════════════════════════════════╗
	// ║                      MODULES                         ║
	// ╚══════════════════════════════════════════════════════╝

	if protoOK(cfg, "smb") {
		tasks = append(tasks,
			nxcTask("WebDAV", "modules", "mod_webdav.txt", "smb", t, cfg, "-M", "webdav"),
			nxcTask("Enum AV/EDR", "modules", "mod_enum_av.txt", "smb", t, cfg, "-M", "enum_av"),
			nxcTask("GPP Passwords", "modules", "mod_gpp_password.txt", "smb", t, cfg, "-M", "gpp_password"),
			nxcTask("GPP AutoLogon", "modules", "mod_gpp_autologin.txt", "smb", t, cfg, "-M", "gpp_autologin"),
			nxcTask("Scheduled Tasks", "modules", "mod_schtask_as.txt", "smb", t, cfg, "-M", "schtask_as"),
			nxcTask("WiFi Passwords", "modules", "mod_wifi.txt", "smb", t, cfg, "-M", "wifi"),
		)
	}
	if protoOK(cfg, "ldap") {
		tasks = append(tasks,
			nxcTask("MachineAccountQuota", "modules", "mod_maq.txt", "ldap", t, cfg, "-M", "maq"),
			nxcTask("AD Certificate Services", "modules", "mod_adcs.txt", "ldap", t, cfg, "-M", "adcs"),
			nxcTask("BloodHound Collection", "modules", "mod_bloodhound.txt", "ldap", t, cfg, "-M", "bloodhound", "-o", "COLLECTION_METHOD=All"),
			nxcTask("Tombstone Query", "modules", "mod_tombstone.txt", "ldap", t, cfg, "-M", "tombstone", "-o", "ACTION=query"),
		)
	}
	if protoOK(cfg, "mssql") {
		tasks = append(tasks,
			nxcTask("Spider Plus", "modules", "mod_spider_plus.txt", "mssql", t, cfg, "-M", "spider_plus", "-o", "DOWNLOAD_FLAG=True"),
			nxcTask("MSSQL Privs", "modules", "mod_mssql_priv.txt", "mssql", t, cfg, "-M", "mssql_priv"),
		)
	}

	// ╔══════════════════════════════════════════════════════╗
	// ║                SECRETS & CREDENTIALS                  ║
	// ╚══════════════════════════════════════════════════════╝

	if protoOK(cfg, "smb") {
		tasks = append(tasks,
			nxcTask("SAM Dump", "secrets", "sec_sam.txt", "smb", t, cfg, "--sam"),
			nxcTask("LSA Dump", "secrets", "sec_lsa.txt", "smb", t, cfg, "--lsa"),
			nxcTask("NTDS Dump (ntdsutil)", "secrets", "sec_ntds.txt", "smb", t, cfg, "-M", "ntdsutil"),
		)
	}
	if protoOK(cfg, "ldap") {
		tasks = append(tasks,
			nxcTask("LAPS Passwords", "secrets", "sec_laps.txt", "ldap", t, cfg, "-M", "laps"),
			nxcTask("gMSA Passwords", "secrets", "sec_gmsa.txt", "ldap", t, cfg, "--gmsa"),
		)
	}

	// ╔══════════════════════════════════════════════════════╗
	// ║                     KERBEROS                          ║
	// ╚══════════════════════════════════════════════════════╝

	if protoOK(cfg, "ldap") {
		tasks = append(tasks,
			nxcTask("ASREProast", "kerberos", "kerb_asreproast.txt", "ldap", t, cfg, "--asreproast", "kerb_asreproast_hashes.txt"),
			nxcTask("Kerberoast", "kerberos", "kerb_kerberoast.txt", "ldap", t, cfg, "--kerberoasting", "kerb_kerberoast_hashes.txt"),
		)
	}

	// ╔══════════════════════════════════════════════════════╗
	// ║                  PASSWORD SPRAYING                    ║
	// ╚══════════════════════════════════════════════════════╝

	if cfg.UserFile != "" && cfg.PassFile != "" {
		tasks = append(tasks, Task{
			Name:     "Password Spray (continue-on-success)",
			Category: "spray",
			Protocol: "smb",
			Command:  "nxc",
			Args:     buildSprayArgs("smb", t, cfg.UserFile, cfg.PassFile, cfg, true),
			OutFile:  "spray_combos.txt",
		})
		tasks = append(tasks, Task{
			Name:     "Password Spray (no-bruteforce)",
			Category: "spray",
			Protocol: "smb",
			Command:  "nxc",
			Args:     buildSprayArgs("smb", t, cfg.UserFile, cfg.PassFile, cfg, false),
			OutFile:  "spray_nobrute.txt",
		})
	} else if cfg.UserFile != "" && cfg.Pass != "" {
		tasks = append(tasks, Task{
			Name:     "Password Spray (single pass, no-bruteforce)",
			Category: "spray",
			Protocol: "smb",
			Command:  "nxc",
			Args:     buildSinglePassSprayArgs("smb", t, cfg.UserFile, cfg.Pass, cfg),
			OutFile:  "spray_single.txt",
		})
	}

	// ╔══════════════════════════════════════════════════════╗
	// ║          VULNERABILITY CHECKS (last, 30s timeout)    ║
	// ╚══════════════════════════════════════════════════════╝
	// Vuln checks run last so enum/secrets/modules finish first.
	// 30s timeout per check -- they're yes/no, if it hasn't
	// responded by then, the target is patched or filtered.

	if protoOK(cfg, "smb") {
		vulnTimeout := 30
		vulns := []Task{
			nxcTask("ZeroLogon (CVE-2020-1472)", "vulns", "vuln_zerologon.txt", "smb", t, cfg, "-M", "zerologon"),
			nxcTask("PetitPotam", "vulns", "vuln_petitpotam.txt", "smb", t, cfg, "-M", "petitpotam"),
			nxcTask("noPac / sAMAccountName", "vulns", "vuln_nopac.txt", "smb", t, cfg, "-M", "nopac"),
			nxcTask("PrintNightmare", "vulns", "vuln_printnightmare.txt", "smb", t, cfg, "-M", "printnightmare"),
			nxcTask("Print Spooler", "vulns", "vuln_spooler.txt", "smb", t, cfg, "-M", "spooler"),
			nxcTask("MS17-010 (EternalBlue)", "vulns", "vuln_ms17010.txt", "smb", t, cfg, "-M", "ms17-010"),
		}
		for i := range vulns {
			vulns[i].TimeoutSec = vulnTimeout
		}
		tasks = append(tasks, vulns...)
	}

	return tasks
}

func buildSprayArgs(protocol, target, userFile, passFile string, cfg Config, continueOnSuccess bool) []string {
	args := []string{protocol, target, "-u", userFile, "-p", passFile}
	if cfg.Domain != "" {
		args = append(args, "-d", cfg.Domain)
	}
	if continueOnSuccess {
		args = append(args, "--continue-on-success")
	} else {
		args = append(args, "--no-bruteforce")
	}
	return args
}

func buildSinglePassSprayArgs(protocol, target, userFile, pass string, cfg Config) []string {
	args := []string{protocol, target, "-u", userFile, "-p", pass}
	if cfg.Domain != "" {
		args = append(args, "-d", cfg.Domain)
	}
	args = append(args, "--no-bruteforce")
	return args
}

// ── Live Progress Bar ───────────────────────────────────────────────────────

func renderBar(completed, total int, width int) string {
	if total == 0 {
		return ""
	}
	pct := float64(completed) / float64(total)
	filled := int(pct * float64(width))
	if filled > width {
		filled = width
	}
	empty := width - filled

	bar := BrightGrn + strings.Repeat("█", filled) + Reset +
		Dim + strings.Repeat("░", empty) + Reset

	return fmt.Sprintf(" %s %s%3d%% %s(%d/%d)%s",
		bar, Bold, int(pct*100), Reset+Dim, completed, total, Reset)
}

type liveUI struct {
	mu          sync.Mutex
	total       int
	completed   int
	spinIdx     int
	currentTask string
	stopCh      chan struct{}
	doneCh      chan struct{}
}

func newLiveUI(total int) *liveUI {
	return &liveUI{
		total:  total,
		stopCh: make(chan struct{}),
		doneCh: make(chan struct{}),
	}
}

func (ui *liveUI) start() {
	fmt.Print(HideCur)
	fmt.Println()
	fmt.Println()

	go func() {
		defer close(ui.doneCh)
		ticker := time.NewTicker(80 * time.Millisecond)
		defer ticker.Stop()

		for {
			select {
			case <-ui.stopCh:
				return
			case <-ticker.C:
				ui.redraw()
			}
		}
	}()
}

func (ui *liveUI) redraw() {
	ui.mu.Lock()
	defer ui.mu.Unlock()

	spin := BrightCyn + spinFrames[ui.spinIdx%len(spinFrames)] + Reset
	ui.spinIdx++

	bar := renderBar(ui.completed, ui.total, 30)

	fmt.Printf("\033[2A")
	fmt.Print(ClearLine)
	if ui.currentTask != "" {
		fmt.Printf("  %s %s\r\n", spin, ui.currentTask)
	} else {
		fmt.Print("\r\n")
	}
	fmt.Print(ClearLine)
	fmt.Printf("  %s\r\n", bar)
}

func (ui *liveUI) setCurrentTask(line string) {
	ui.mu.Lock()
	defer ui.mu.Unlock()
	ui.currentTask = line
}

func (ui *liveUI) completeTask(resultLine string) {
	ui.mu.Lock()
	defer ui.mu.Unlock()

	ui.completed++

	fmt.Printf("\033[2A")
	fmt.Print(ClearLine)
	fmt.Printf("%s\r\n", resultLine)
	fmt.Print(ClearLine + "\r\n")
	fmt.Print(ClearLine + "\r\n")
}

func (ui *liveUI) stop() {
	close(ui.stopCh)
	<-ui.doneCh

	ui.mu.Lock()
	fmt.Printf("\033[2A")
	fmt.Print(ClearLine)
	fmt.Print("\r\n")
	fmt.Print(ClearLine)
	bar := renderBar(ui.completed, ui.total, 30)
	fmt.Printf("  %s  %s\r\n", bar, BrightGrn+"done"+Reset)
	ui.mu.Unlock()

	fmt.Print(ShowCur)
}

// ── Task Runner ─────────────────────────────────────────────────────────────

func runTasks(tasks []Task, timeoutSec int, outDir string) []Result {
	results := make([]Result, len(tasks))

	ui := newLiveUI(len(tasks))
	ui.start()

	for i, t := range tasks {
		taskLabel := fmt.Sprintf("%s %s %s",
			colorProto(t.Protocol),
			bold(t.Name),
			dim(fmt.Sprintf("[%s]", t.Category)))
		ui.setCurrentTask(taskLabel)

		start := time.Now()
		cmd := exec.Command(t.Command, t.Args...)
		cmd.Dir = outDir

		// Feed stdin if needed (for commands that prompt)
		if t.PipeStdin != "" {
			cmd.Stdin = strings.NewReader(t.PipeStdin)
		}

		var outBytes []byte
		var err error

		done := make(chan struct{})
		go func() {
			outBytes, err = cmd.CombinedOutput()
			close(done)
		}()

		// Use per-task timeout if set, otherwise global
		taskTimeout := timeoutSec
		if t.TimeoutSec > 0 {
			taskTimeout = t.TimeoutSec
		}

		select {
		case <-done:
		case <-time.After(time.Duration(taskTimeout) * time.Second):
			if cmd.Process != nil {
				cmd.Process.Kill()
			}
			<-done
			err = fmt.Errorf("timeout after %ds", taskTimeout)
		}

		elapsed := time.Since(start)
		output := string(outBytes)

		r := Result{
			Task:    t,
			Output:  output,
			Elapsed: elapsed,
		}

		if adErr := parseADError(output); adErr != "" {
			r.Success = false
			r.Err = adErr
		} else if err != nil {
			// nxc often exits non-zero even when it produced useful output.
			// Let validateOutput decide if we got real data or not, rather
			// than treating every non-zero exit as a hard failure.
			r.Success = true // tentatively -- validateOutput may override
			r.Err = err.Error()
		} else {
			r.Success = true
		}

		// Detect Kerberos clock skew -- give actionable hint
		if strings.Contains(output, "KRB_AP_ERR_SKEW") {
			r.Success = true
			r.ClockSkew = true
		}

		// Validate: did we get actual data or just auth banners?
		hasData, dataCount, hasErrors := validateOutput(output)

		// If nxc exited non-zero AND produced no useful data, it's a real failure.
		// But if it exited non-zero and produced data, treat it as success.
		if r.Err != "" && !hasData && !hasErrors {
			r.Success = false
		} else if r.Err != "" && (hasData || hasErrors) {
			r.Err = "" // clear the exit code error, output speaks for itself
		}

		elapsed_s := fmt.Sprintf("%.1fs", elapsed.Seconds())
		var resultLine string
		if r.ClockSkew {
			r.NoData = true
			resultLine = fmt.Sprintf("  %s  %s %-28s %s  %s",
				BrightYlw+"○"+Reset,
				colorProto(t.Protocol),
				t.Name,
				dim(elapsed_s),
				BrightYlw+"clock skew — adjust time with faketime or ntpdate"+Reset)
		} else if r.Success && hasData {
			resultLine = fmt.Sprintf("  %s  %s %-28s %s  %s",
				BrightGrn+"✓"+Reset,
				colorProto(t.Protocol),
				t.Name,
				dim(elapsed_s),
				dim(fmt.Sprintf("(%d lines)", dataCount)))
		} else if r.Success && hasErrors {
			r.NoData = true
			resultLine = fmt.Sprintf("  %s  %s %-28s %s  %s",
				BrightYlw+"○"+Reset,
				colorProto(t.Protocol),
				t.Name,
				dim(elapsed_s),
				BrightYlw+"access denied / insufficient privileges"+Reset)
		} else if r.Success && !hasData {
			r.NoData = true
			resultLine = fmt.Sprintf("  %s  %s %-28s %s  %s",
				BrightYlw+"○"+Reset,
				colorProto(t.Protocol),
				t.Name,
				dim(elapsed_s),
				BrightYlw+"no data returned"+Reset)
		} else {
			resultLine = fmt.Sprintf("  %s  %s %-28s %s  %s",
				BrightRed+"✗"+Reset,
				colorProto(t.Protocol),
				t.Name,
				dim(elapsed_s),
				Red+r.Err+Reset)
		}

		ui.completeTask(resultLine)
		results[i] = r
	}

	ui.setCurrentTask("")
	ui.stop()

	return results
}

// ── Report (WinPEAS-style) ──────────────────────────────────────────────────

func writeReport(results []Result, cfg Config) {
	// ── Terminal report ──
	printTerminalReport(results, cfg)

	// ── Plain text report file ──
	writePlainReport(results, cfg)
}

func printTerminalReport(results []Result, cfg Config) {
	fmt.Println()

	// Group results by category
	catOrder := []string{"enum", "vulns", "secrets", "kerberos", "modules", "spray"}
	catColors := map[string]string{
		"enum":     BrightBlu,
		"vulns":    BrightRed,
		"secrets":  BrightRed,
		"kerberos": BrightYlw,
		"modules":  BrightCyn,
		"spray":    BrightMag,
	}
	catTitles := map[string]string{
		"enum":     "ENUMERATION",
		"vulns":    "VULNERABILITY CHECKS",
		"secrets":  "SECRETS & CREDENTIALS",
		"kerberos": "KERBEROS",
		"modules":  "MODULES",
		"spray":    "PASSWORD SPRAYING",
	}

	grouped := map[string][]Result{}
	for _, r := range results {
		grouped[r.Task.Category] = append(grouped[r.Task.Category], r)
	}

	for _, cat := range catOrder {
		catResults, exists := grouped[cat]
		if !exists {
			continue
		}

		color := catColors[cat]
		title := catTitles[cat]
		fmt.Println(sectionHeader(title, color))

		// Collect no-data tasks to collapse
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

			// Print cleaned output with boilerplate stripped
			cleanPlain, _ := cleanNXCOutput(r.Output)
			stripped := stripBoilerplate(cleanPlain)
			if stripped == "" {
				fmt.Printf("  %s  %s\n", Dim+"│"+Reset, dim("(no output)"))
				continue
			}

			// Re-colorize the stripped output
			for _, line := range strings.Split(stripped, "\n") {
				colored := nxcStatusRe.ReplaceAllStringFunc(line, func(m string) string {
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
				highlighted := highlightFindings(colored)
				fmt.Printf("  %s  %s\n", Dim+"│"+Reset, highlighted)
			}
		}

		// Collapsed no-data line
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

	passed, failed, nodata := 0, 0, 0
	var totalDur time.Duration
	for _, r := range results {
		totalDur += r.Elapsed
		if r.NoData {
			nodata++
		} else if r.Success {
			passed++
		} else {
			failed++
		}
	}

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
func highlightFindings(line string) string {
	lower := strings.ToLower(line)

	// Admin / high-priv indicators
	if strings.Contains(lower, "admin") ||
		strings.Contains(lower, "domain admins") ||
		strings.Contains(lower, "enterprise admins") {
		return BrightYlw + line + Reset
	}

	// Hashes and credentials
	if strings.Contains(line, ":::") || // NTLM hash format
		strings.Contains(lower, "password") ||
		strings.Contains(lower, "cleartext") ||
		strings.Contains(lower, "laps") {
		return BrightRed + Bold + line + Reset
	}

	// Positive findings
	if strings.Contains(line, "[+]") {
		return line // already colorized by cleanNXCOutput
	}

	// Delegation
	if strings.Contains(lower, "delegation") ||
		strings.Contains(lower, "unconstrained") ||
		strings.Contains(lower, "constrained") {
		return BrightYlw + line + Reset
	}

	// Vulnerability hits
	if strings.Contains(lower, "vulnerable") ||
		strings.Contains(lower, "vuln") ||
		strings.Contains(lower, "ms17-010") ||
		strings.Contains(lower, "zerologon") ||
		strings.Contains(lower, "petitpotam") ||
		strings.Contains(lower, "printnightmare") ||
		strings.Contains(lower, "nopac") {
		return Bold + BrightRed + line + Reset
	}

	// Certificate services
	if strings.Contains(lower, "adcs") ||
		strings.Contains(lower, "certificate") ||
		strings.Contains(lower, "esc") {
		return BrightMag + line + Reset
	}

	// AV/EDR detection
	if strings.Contains(lower, "defender") ||
		strings.Contains(lower, "crowdstrike") ||
		strings.Contains(lower, "sentinel") ||
		strings.Contains(lower, "carbon black") ||
		strings.Contains(lower, "symantec") ||
		strings.Contains(lower, "sophos") ||
		strings.Contains(lower, "antivirus") {
		return BrightYlw + line + Reset
	}

	// READ/WRITE on shares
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

	catOrder := []string{"enum", "vulns", "secrets", "kerberos", "modules", "spray"}
	catTitles := map[string]string{
		"enum":     "ENUMERATION",
		"vulns":    "VULNERABILITY CHECKS",
		"secrets":  "SECRETS & CREDENTIALS",
		"kerberos": "KERBEROS",
		"modules":  "MODULES",
		"spray":    "PASSWORD SPRAYING",
	}

	grouped := map[string][]Result{}
	for _, r := range results {
		grouped[r.Task.Category] = append(grouped[r.Task.Category], r)
	}

	for _, cat := range catOrder {
		catResults, exists := grouped[cat]
		if !exists {
			continue
		}
		title := catTitles[cat]
		sb.WriteString(fmt.Sprintf("╔══════════════════════════════════════════════════════════╗\n"))
		sb.WriteString(fmt.Sprintf("║  %-54s  ║\n", title))
		sb.WriteString(fmt.Sprintf("╚══════════════════════════════════════════════════════════╝\n\n"))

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

	// Summary
	passed, failed, nodata := 0, 0, 0
	var totalDur time.Duration
	for _, r := range results {
		totalDur += r.Elapsed
		if r.NoData {
			nodata++
		} else if r.Success {
			passed++
		} else {
			failed++
		}
	}

	sb.WriteString(fmt.Sprintf("\n═══════════════════════════════════════════════════════════\n"))
	sb.WriteString(fmt.Sprintf("Total: %d | Passed: %d | Failed: %d | No Data: %d | Duration: %s\n",
		len(results), passed, failed, nodata, totalDur.Round(time.Second)))
	sb.WriteString(fmt.Sprintf("═══════════════════════════════════════════════════════════\n"))

	os.WriteFile(reportPath, []byte(sb.String()), 0640)
}
