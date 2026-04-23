# Salvo

NetExec (nxc) automation wrapper. Runs all common AD enumeration, vulnerability checks, secret dumping, and module scans in one shot. Produces a clean terminal report and saves a plain text `report.txt`.

```
███████╗ █████╗ ██╗    ██╗   ██╗ ██████╗
██╔════╝██╔══██╗██║    ██║   ██║██╔═══██╗
███████╗███████║██║    ██║   ██║██║   ██║
╚════██║██╔══██║██║    ╚██╗ ██╔╝██║   ██║
███████║██║  ██║███████╗╚████╔╝ ╚██████╔╝
╚══════╝╚═╝  ╚═╝╚══════╝ ╚═══╝   ╚═════╝
```

## Install

Requires Go 1.21+ and [NetExec](https://github.com/Pennyw0rth/NetExec) (`nxc`) on PATH.

```bash
go build -o salvo .
```

## Usage

```bash
# Run everything
salvo -t <target> -u <user> -p <pass> -d <domain>

# Single category
salvo -t <target> -u <user> -p <pass> -d <domain> -c vulns

# Pass-the-hash
salvo -t <target> -u <user> -H <hash> -d <domain>

# Kerberos auth
salvo -t <target> -u <user> -p <pass> -d <domain> -kerberos

# Password spray
salvo -t <target> -U users.txt -P passes.txt -d <domain> -c spray
```

## What It Does

1. **Pre-flight** : probes all 10 nxc protocols in parallel (SMB, LDAP, MSSQL, WinRM, WMI, SSH, RDP, FTP, VNC, NFS)
2. **Module discovery** : runs `nxc <proto> --list-modules` to detect available modules, auto-skips missing ones
3. **Task execution** : runs up to 43 checks sequentially across 6 categories
4. **Report** : WinPEAS-style colored terminal report + plain text `report.txt`

## Categories

| Category | Tasks | Description |
|----------|-------|-------------|
| `enum` | 15 | RID brute, shares, users, groups, pass policy, disks, delegation, DACL |
| `vulns` | 6 | ZeroLogon, PetitPotam, noPac, PrintNightmare, Spooler, EternalBlue |
| `secrets` | 5 | SAM, LSA, NTDS, LAPS, gMSA |
| `kerberos` | 2 | ASREProast, Kerberoast |
| `modules` | 12 | WebDAV, AV/EDR enum, GPP passwords, ADCS, BloodHound, and more |
| `spray` | 3 | Password spraying (requires `-U` and `-P`/`-p`) |

## Flags

| Flag | Description |
|------|-------------|
| `-t` | Target host/range/CIDR (required) |
| `-d` | Domain name |
| `-u` | Username |
| `-U` | Username file |
| `-p` | Password |
| `-P` | Password file |
| `-H` | NTLM hash |
| `-c` | Run single category: `enum`, `vulns`, `secrets`, `kerberos`, `spray`, `modules` |
| `-o` | Output directory (default: `salvo_<timestamp>`) |
| `-timeout` | Per-command timeout in seconds (default: 300) |
| `-kerberos` | Use Kerberos authentication |
| `-use-kcache` | Use Kerberos ccache file |
| `-local-auth` | Use local authentication |

## Output

Results are shown with three states:
- **✓** — real data returned
- **○** — no data (insufficient privileges, access denied, or empty result)
- **✗** — hard failure (timeout, connection error)

Tasks with no data are collapsed in the report. Only findings are shown.
