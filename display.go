package main

import "strings"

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

// ── Text Helpers ────────────────────────────────────────────────────────────

func info(msg string) string { return BrightBlu + "[*] " + Reset + msg }
func warn(msg string) string { return BrightYlw + "[!] " + Reset + msg }
func dim(msg string) string  { return Dim + msg + Reset }
func bold(msg string) string { return Bold + msg + Reset }
func label(l, v string) string {
	return Dim + l + Reset + " " + Bold + v + Reset
}

// ── Protocols ───────────────────────────────────────────────────────────────

var allProtocols = []string{"smb", "ldap", "mssql", "winrm", "wmi", "ssh", "rdp", "ftp", "vnc", "nfs"}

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

// ── Categories ──────────────────────────────────────────────────────────────

// categoryOrder is the canonical display order for reports.
var categoryOrder = []string{"enum", "vulns", "secrets", "kerberos", "modules", "spray"}

type categoryInfo struct {
	Title string
	Color string
}

var categoryMeta = map[string]categoryInfo{
	"enum":     {"ENUMERATION", BrightBlu},
	"vulns":    {"VULNERABILITY CHECKS", BrightRed},
	"secrets":  {"SECRETS & CREDENTIALS", BrightRed},
	"kerberos": {"KERBEROS", BrightYlw},
	"modules":  {"MODULES", BrightCyn},
	"spray":    {"PASSWORD SPRAYING", BrightMag},
}

// colorCat returns a colored category name for inline text.
// vulns gets Bold treatment to stand out as higher-severity.
func colorCat(cat string) string {
	meta, ok := categoryMeta[cat]
	if !ok {
		return cat
	}
	if cat == "vulns" {
		return Bold + meta.Color + cat + Reset
	}
	return meta.Color + cat + Reset
}
