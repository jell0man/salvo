package main

import (
	"bufio"
	"fmt"
	"os/exec"
	"strings"
	"sync"
)

// preflight probes every nxc protocol in parallel with the supplied creds,
// returning a map of protocol -> auth succeeded.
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
