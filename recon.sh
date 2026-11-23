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

scan_target() {
  local IP=${1:-}
  mkdir -p "$eJPT_ROOT/$IP"
  cd "$eJPT_ROOT/$IP"
  _print_banner
  if [[ -z "$IP" ]]; then
    echo -e "${RED}[X]${NC} You must introduce an IP. Usage: scan <ip>"
    return 1
  fi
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
  hyprctl dispatch "hl.dsp.exec_cmd([[kitty -e env INIT_CMD='clear && cd $eJPT_ROOT && rustscan -a "$IP" -p $ports --ulimit 5000 -- -sC -sV -oG services.gnmap' zsh]])" > /dev/null
  # TODO add services Scan
}

tool_help() {
  cat << EOF
${YELLOW}Use:${NC} scan <command> [args]

  ${GREEN}scan <name> <ip>${NC}   Creates work space and launchs the full recon.
  ${GREEN}help${NC}                This help.S
EOF
}

main() {
  local cmd="${1:-help}"
  (( $# > 0 )) && shift
  case "$cmd" in
    scan)  scan_target  "$@"  ;;
    help|-h|--help) tool_help ;;
    *) echo "${RED}[X]${NC} Unknow command: $cmd"; tool_help; return 1 ;;
  esac
}

main "$@"
