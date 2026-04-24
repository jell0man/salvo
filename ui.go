package main

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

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

// printStartupSummary prints the target/domain/user/auth block shown after the banner.
func printStartupSummary(cfg Config) {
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
