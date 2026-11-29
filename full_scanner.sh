#!/usr/bin/env bash
set -euo pipefail

# === VARIABLES === #

# --- Fixed Variables --- #

FOLDER_ROOT="~/eJPT"
GREEN=$'\033[0;32m'
RED=$'\033[0;31m'
YELLOW=$'\033[0;33m'
PURPLE=$'\033[0;35m'
CYAN=$'\033[0;36m'
ORANGE=$'\033[38;5;208m'
NC=$'\033[0m'

# === FUNCTIONS === #

# --- Initial Banner --- #

_print_banner()
{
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

# --- Nmap Scanner --- #

nmap_port_scanner()
{
  # Target IP
  local target="${1:-}"
  # XML with ports info
  local xml="scans/nmap/port_scan.xml"
  # State, ports and open variable initialization.
  local state ports open=""

  # Create nmap work directory
  mkdir -p "$FOLDER_ROOT/scans/nmap"

  echo "${CYAN}[*]${NC} Scanning ports on machine..."

  # Scan ports on target machine
  nmap -Pn -T4 --min-rate 1000 -p- -v -oX $FOLDER_ROOT/scans/nmap/port_scan.xml $target >/dev/null

  for state in filtered closed open; do
    ports=$(xmllint --xpath "//port[state/@state='$state']/@portid" "$xml" 2>/dev/null \
              grep -oP '\d+' | paste -sd, || true)
    [[ -z $ports ]] && continue

    echo "${CYAN} ├─ ${NC}${YELLOW}[$state]${NC} $ports" >&2
    [[ $state == open ]] && open=$ports
  done

  if [[ -z $open ]]; then
    echo "${RED}[*]${NC} No ports were found open. ${ORANGE}Check connection with the target.${NC}"
  else
    echo "${GREEN}[*]${NC} Open ports: $open"
  fi
}

# nmap -Pn -T4 --min-rate 1000 -p- -v <target>
# nmap -Pn -T4 --min-rate 1000 -p- -sCV --open <target>
