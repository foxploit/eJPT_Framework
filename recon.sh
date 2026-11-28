#!/usr/bin/env bash

set -uo pipefail

eJPT_ROOT="/home/x0n3/ciber/eJPT"
INFO_FILE="/home/x0n3/ciber/eJPT/info.lab"
IP_FILE="/home/x0n3/ciber/eJPT/IP.lab"
GREEN=$'\033[0;32m'
RED=$'\033[0;31m'
YELLOW=$'\033[0;33m'
PURPLE=$'\033[0;35m'
CYAN=$'\033[0;36m'
NC=$'\033[0m'

_current_ip()        { command cat "$IP_FILE" 2>/dev/null; }

_print_banner() {
  cat << EOF

  ${CYAN}███████╗${NC}     ${RED}██╗${NC}${YELLOW}██████╗ ${NC}${GREEN}████████╗${NC}
  ${CYAN}██╔════╝${NC}     ${RED}██║${NC}${YELLOW}██╔══██╗${NC}${GREEN}╚══██╔══╝${NC}
  ${CYAN}█████╗  ${NC}     ${RED}██║${NC}${YELLOW}██████╔╝${NC}${GREEN}   ██║   ${NC}
  ${CYAN}██╔══╝  ${NC}${RED}██${NC}   ${RED}██║${NC}${YELLOW}██╔═══╝ ${NC}${GREEN}   ██║   ${NC}
  ${CYAN}███████╗${NC}${RED}╚█████╔╝${NC}${YELLOW}██║${NC}${GREEN}        ██║   ${NC}
  ${CYAN}╚══════╝${NC} ${RED}╚════╝${NC} ${YELLOW}╚═╝${NC}${GREEN}        ╚═╝   ${NC}

       ${PURPLE}developed by foxploit${NC}

EOF
}

_scan_ftp() {
  local IP="${1:-}"
  local ftp_port="${2:-}"
  local pid=$(echo $KITTY_PID)

  mkdir -p ftp && cd ftp
  echo -e "${YELLOW}[-]${NC} Trying anonymous ftp login..."
  if ! curl -s -u "anonymous:password" "ftp://$IP:$ftp_port/" > /dev/null 2>&1; then
    echo -e "${RED}[X]${NC} Anonymous Login failed on port $ftp_port."
    echo -e "${RED}[X] FTP $ftp_port:${NC} Anonymous login failed" >> "$eJPT_ROOT/$IP/events.log"
    sleep 2
    kill "$pid"
    return 1
  fi
  echo -e "${GREEN}[+]${NC} Correct Anonymous login."
  echo -e "${GREEN}[+] FTP $ftp_port:${NC} Connected with Anonymous login." >> "$eJPT_ROOT/$IP/events.log"
  echo -e "${YELLOW}[-]${NC} Downloading FTP files..."
  wget -m "ftp://anonymous:anonymous@$IP:$ftp_port/" >/dev/null 2>&1

  sleep 1
  local n_files=$(find "$IP" -type f ! -name ".listing" 2>/dev/null | wc -l)
  if (( n_files > 0 )); then
    echo -e "${GREEN}[+]${NC} $n_files file(s) downloaded."
    echo -e "${GREEN}[+] FTP $ftp_port:${NC} $n_files file(s) downloades -> cat $eJPT_ROOT/$IP/events.log" >> "$eJPT_ROOT/$IP/events.log"
    xovscode .
    sleep 2
    kill "$pid"
  else
    echo -e "${RED}[X]${NC} No files where downloaded. ${YELLOW}Inspect by urself${NC} -> ftp -A -v $IP $ftp_port."
    echo -e "${RED}[+] FTP $ftp_port:${NC} No file(s) downloaded with anonymous login." >> "$eJPT_ROOT/$IP/events.log"
    sleep 2
    kill "$pid"
  fi
}

_scan_ssh() {
  local IP=${1:-}
  local ssh_port=${2:-22}
  local dir="$eJPT_ROOT/$IP/ssh"
  local outfile="$dir/ssh-audit.txt"
  local pid=$(echo $KITTY_PID)

  mkdir -p "$dir"
  /home/x0n3/15-Herramientas/ssh-audit/ssh-audit.py -v "$IP" -p "$ssh_port" | tee "$outfile"

  {
    echo "${GREEN}[+] SSH Version:${NC} $(grep '(gen) software:' "$outfile" | awk -F': ' '{print $2}')"
    echo "${GREEN}[+] Fallos críticos:${NC}"
    grep '\[fail\]' "$outfile" | awk -F' -- ' '{print $1}' | sed 's/^/    /' | sort -u
    echo "${GREEN}[+] Fingerprints:${NC}"
    grep '(fin)' "$outfile"
    echo "${GREEN}[+] Notas adicionales:${NC}"
    grep '(nfo)' "$outfile"
  } >> "$eJPT_ROOT/$IP/events.log"

  sleep 2
  kill "$pid"
}

_web_scan() {
  local IP=${1:-}
  local web_port=${2:-}
  local pid=$(echo $KITTY_PID)

  mkdir -p web && cd web
  status=$(curl -s -o robots.txt -w "%{http_code}" "http://$IP:$web_port/robots.txt")
  if [ "$status" = "200" ] && [ -s robots.txt ]; then
    echo -e "${GREEN}[+] Found robots.txt${NC}:" >> "$eJPT_ROOT/$IP/events.log" && command cat robots.txt >> tee -a "$eJPT_ROOT/$IP/events.log"
  else
    echo -e "${RED}[+] robots.txt was not found.${NC}" >> "$eJPT_ROOT/$IP/events.log"
  fi
   feroxbuster -w /home/x0n3/15-Herramientas/00-Web/Wordlists/SecLists/Discovery/Web-Content/common.txt --scan-dir-listings --force-recursion -r -t 20 -A -C 404 -u "http://$IP:$web_port/"

  sleep 2
  kill "$pid"
}

scan_target() {
  local IP=${1:-}
  _print_banner
  if [[ -z "$IP" ]]; then
    echo -e "${RED}[X]${NC} You must introduce an IP. Usage: scan <ip>"
    return 1
  fi
  mkdir -p "$eJPT_ROOT/$IP"
  cd "$eJPT_ROOT/$IP"
  pkill -f "tail -n0 -f $eJPT_ROOT/$IP/events.log" 2>/dev/null
  : > events.log
  tail -n0 -f "$eJPT_ROOT/$IP/events.log" 2>/dev/null &
  local tail_pid=$!
  echo -e "${YELLOW}[-]${NC} Discovering open ports on machine $IP with rustscan..."
  rustscan -a "$IP" --ulimit 5000 -g > ports.txt
  local ports
  ports="$(grep -oP '\[\K[^\]]+' ports.txt)"

  if [[ -z "$ports" ]]; then
    echo -e "${YELLOW}[-]${NC} Nothing found. Retrying rustscan slower..."
    rustscan -a "$IP" --ulimit 5000 -b 500 -t 3000 --tries 3 -g > ports.txt
    ports="$(grep -oP '\[\K[^\]]+' ports.txt)"
  fi

  if [[ -z "$ports" ]]; then
    echo -e "${YELLOW}[-]${NC} Still nothing. Cross-checking with nmap (-Pn, all ports)..."
    nmap -Pn -p- -T4 --max-retries 2 -oG nmap_fallback.gnmap "$IP" > /dev/null
    ports="$(grep -oP '\d+(?=/open)' nmap_fallback.gnmap | paste -sd, -)"
    [[ -n "$ports" ]] && echo "$IP -> [$ports]" > ports.txt
  fi

  if [[ -z "$ports" ]]; then
    echo -e "${RED}[X]${NC} No ports are open. Check VPN/IP connectivity."
    return 1
  fi

  echo -e "${GREEN}[+]${NC} Available ports: $ports"
  # ! Deciding wether to leave or eliminate this line:
  # ! hyprctl dispatch "hl.dsp.exec_cmd([[kitty -e env INIT_CMD='clear && cd $eJPT_ROOT/$IP && rustscan -a $IP -p $ports --ulimit 5000 -- -sV --version-intensity 2 -T4 --min-rate 1000 -oX services.xml && paste <(xmllint --xpath \"//service/@product\" services.xml 2>/dev/null | grep -oP \"(?<=product=\\\")[^\\\"]*\") <(xmllint --xpath \"//service/@version\" services.xml 2>/dev/null | grep -oP \"(?<=version=\\\")[^\\\"]*\") && searchsploit --nmap services.xml -t' zsh]])" > /dev/null
  echo "$ports" | tr ',' '\n' | while read -r port; do
    case "$port" in
      21|2121)      echo -e "${YELLOW}[-]${NC} Scanning FTP on port $port..."       && hyprctl dispatch "hl.dsp.exec_cmd([[kitty -e env INIT_CMD='clear && cd $eJPT_ROOT/$IP  && /home/x0n3/ciber/eJPT_Framework/recon.sh scan_ftp $IP $port' zsh]])" > /dev/null         ;;
      22)           echo -e "${YELLOW}[-]${NC} Scanning SSH..."       && hyprctl dispatch "hl.dsp.exec_cmd([[kitty -e env INIT_CMD='clear && cd $eJPT_ROOT/$IP && /home/x0n3/ciber/eJPT_Framework/recon.sh scan_ssh $IP $port' zsh]])" > /dev/null                        ;;
      #80|8080)  echo -e "${YELLOW}[-]${NC} Scanning HTTP/S..."    && hyprctl dispatch "hl.dsp.exec_cmd([[kitty -e env INIT_CMD='clear && cd $eJPT_ROOT/$IP && /home/x0n3/ciber/eJPT_Framework/recon.sh web_scan $IP $port' zsh]])" > /dev/null                        ;;
  #    443) ;;
      445|139)      echo -e "${YELLOW}[-]${NC} Scanning SMB..."       && hyprctl dispatch "hl.dsp.exec_cmd([[kitty -e env INIT_CMD='clear && cd $eJPT_ROOT/$IP && /home/x0n3/ciber/eJPT_Framework/recon.sh scan_smb $IP $port' zsh]])" > /dev/null        ;;
  #    25|465|587)   echo -e "${YELLOW}[-]${NC} Scanning SMTP..."      && hyprctl dispatch "hl.dsp.exec_cmd([[kitty -e env INIT_CMD='clear && cd $eJPT_ROOT/$IP && $_scan_smtp $port' zsh]])" > /dev/null       ;;
  #    1443)         echo -e "${YELLOW}[-]${NC} Scanning MSSQL..."     && hyprctl dispatch "hl.dsp.exec_cmd([[kitty -e env INIT_CMD='clear && cd $eJPT_ROOT/$IP && $_scan_mssql $port' zsh]])" > /dev/null      ;;
  #    3306)         echo -e "${YELLOW}[-]${NC} Scanning MySQL..."     && hyprctl dispatch "hl.dsp.exec_cmd([[kitty -e env INIT_CMD='clear && cd $eJPT_ROOT/$IP && $_scan_mysql $port' zsh]])" > /dev/null      ;;
  #    3389|5985)    echo -e "${YELLOW}[-]${NC} Scanning RDP/WinRM..." && hyprctl dispatch "hl.dsp.exec_cmd([[kitty -e env INIT_CMD='clear && cd $eJPT_ROOT/$IP && $_scan_rdp_winrm $port' zsh]])" > /dev/null  ;;
  #    161)          echo -e "${YELLOW}[-]${NC} Scanning SNMP..."      && hyprctl dispatch "hl.dsp.exec_cmd([[kitty -e env INIT_CMD='clear && cd $eJPT_ROOT/$IP && $_scan_snmp $port' zsh]])" > /dev/null       ;;
    esac
  done
  wait
}

tool_help() {
  cat << EOF
${YELLOW}Use:${NC} scan <command> [args]

  ${GREEN}scan <name> <ip>${NC}   Creates work space and launchs the full recon.
  ${GREEN}help${NC}                This help.
EOF
}

main() {
  local cmd="${1:-help}"
  (( $# > 0 )) && shift
  case "$cmd" in
    scan)  scan_target  "$@"  ;;
    scan_ftp) _scan_ftp "$@"  ;;
    scan_ssh) _scan_ssh "$@"  ;;
    web_scan) _web_scan "$@"  ;;
    help|-h|--help) tool_help ;;
    *) echo "${RED}[X]${NC} Unknow command: $cmd"; tool_help; return 1 ;;
  esac
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  main "$@"
fi
