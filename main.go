package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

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
	printStartupSummary(cfg)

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
