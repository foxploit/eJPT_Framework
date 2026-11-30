![banner](/static/banner.png)

![Bash](https://img.shields.io/badge/Bash-5.x-4EAA25?logo=gnubash&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Kali-557C94?logo=linux&logoColor=white)
![Nmap](https://img.shields.io/badge/Powered%20by-Nmap-informational?logo=nmap&logoColor=white)
![Status](https://img.shields.io/badge/Status-Stable-brightgreen)
![License](https://img.shields.io/badge/License-MIT-blue)

# eJPT Scanner

Automated recon tool for eJPT lab/exam machines. Runs port and service discovery, launches per-service NSE scripts, and drops straight into service-specific enumeration (FTP, SSH, HTTP/S, SMB) — so you spend less time typing the same nmap/hydra/smbclient commands and more time thinking about the actual exploitation path.

## Disclaimer

Built with the assistance of Claude (Anthropic) — expect some rough edges and
unpolished code; this was written to solve the initial recon step for the
eJPT exam, not to be a production-grade or general-purpose pentesting
framework.

This tool is intended **for educational purposes and authorized security
testing only** (eJPT lab/exam environments, your own lab, or engagements
where you have explicit permission). Running it against systems you don't
own or don't have written authorization to test is illegal. The author is
not responsible for any misuse.

## What it does

1. **Port scan** — full TCP port sweep (`nmap -p- -sV`), results cached to XML so re-runs don't re-scan.
2. **Service scan** — version detection on open ports only.
3. **Script scan** — maps each detected service to a curated set of NSE scripts (ftp, ssh, telnet, smtp, dns, http/https, smb, snmp, mssql, oracle, mysql, rdp, postgresql, vnc) and runs them automatically.
4. **Targeted modules**, triggered from the scan results:
   - **FTP** — checks anonymous login; downloads all loot if open, otherwise offers `hydra`/`crackmapexec` bruteforce.
   - **SSH** — flags `libssh`, auto-generates a Metasploit resource file for the auth-bypass exploit; optional bruteforce.
   - **HTTP(S)** — fuzzes content with `ffuf`, detects WordPress (→ `wpscan`) and WebDAV (→ points you to the right webshell and the `cadaver` upload command).
   - **SMB** — anonymous share/user enumeration (`crackmapexec`, `enum4linux`), share-name fuzzing, credential bruteforce, and authenticated enumeration + recursive download with `smbmap`.

MSSQL, MySQL, SNMP, RDP, etc. are left to their NSE scripts from the script-scan stage — enough to catch the classic empty/default credential misconfigs without needing a dedicated module.

## Requirements

Kali (or similar) with these on `PATH`:
`nmap`, `xmllint`, `hydra`, `crackmapexec`, `enum4linux`, `smbclient`, `smbmap`, `ffuf`, `wpscan`, `msfconsole`, `wget`

## Usage

```bash
./ejpt.sh scan <target>
./ejpt.sh scan <target> --brute-force
./ejpt.sh scan --creds admin:admin123 <target>
./ejpt.sh scan <target> --creds admin --brute-force
```

| Flag | Description |
|---|---|
| `--creds <user[:pass]>` | Known credentials — user only, pass only, or both |
| `--brute-force` | Enable bruteforce where creds are missing/incomplete |
| `--verbose` | Debug output (`set -x`) |
| `-h`, `--help` | Show usage |

## Output

Everything lands under `~/eJPT/`:

```
~/eJPT/
├── ports.ejpt                  # open ports from the initial scan
├── services_versions.ejpt      # detected service versions
├── scans/nmap/                 # all raw XML output (port/service/script scans)
└── loot/
    ├── ftp/                    # downloaded anonymous FTP content
    ├── wordpress_<port>/       # wpscan output
    └── smb/                    # cme/enum4linux output, share listings, smbmap dumps
```

## Notes

- Built specifically for eJPT-style initial recon — not a general-purpose pentest framework. Post-exploitation and pivoting are out of scope by design.
- Results are cached (XML files reused if they already exist), so re-running the scan on the same target is fast.
