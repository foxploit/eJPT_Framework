#!/usr/bin/env bash
set -euo pipefail

# === VARIABLES === #

# --- Fixed Variables --- #

FOLDER_ROOT="$HOME/eJPT"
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
  local xml="$FOLDER_ROOT/scans/nmap/port_scan.xml"
  # State, ports and open variable initialization.
  local state ports open=""

  # Create nmap work directory
  mkdir -p "$FOLDER_ROOT/scans/nmap"

  echo -e "${CYAN}[*]${NC} Scanning ports on machine..."

  # Scan ports on target machine
  nmap -Pn -T4 --min-rate 1000 -p- -v -oX $xml $target >/dev/null

  # XML Parser to obtain ports status from result
  for state in filtered closed open; do
    ports=$(xmllint --xpath "//port[state/@state='$state']/@portid" "$xml" 2>/dev/null \
            | grep -oP '\d+' | paste -sd, || true)
    [[ -z $ports ]] && continue

    echo -e "${CYAN} ├─ ${NC}${YELLOW}[$state]${NC} $ports" >&2
    [[ $state == open ]] && open=$ports
  done

  if [[ -z $open ]]; then
    echo -e "${RED}[*]${NC} No ports were found open. ${ORANGE}Check connection with the target.${NC}"
    return 0
  else
    echo -e "${GREEN}[*]${NC} Open ports: $open"
    echo "$open" > $FOLDER_ROOT/ports.ejpt
  fi
}

# --- Nmap Service Scanner --- #

nmap_service_scanner()
{
  # Target IP
  local target="${1:-}"
  # XML with services version.
  local xml="$FOLDER_ROOT/scans/nmap/services_scan.xml"
  # Get ports from previous scanner
  local ports="$(cat $FOLDER_ROOT/ports.ejpt)"

  echo -e "${CYAN}[*]${NC} Scanning services on machine..."

  # Scan services on target machine
  nmap -p $ports -T4 --min-rate 1000 -sV -oX $xml $target >/dev/null

  # XML Parser to obtain services version from results
  versions=$(xmllint --xpath '//port[state/@state="open"]/service[@product]' "$xml" 2>/dev/null \
              | grep -oP '<service [^>]*' \
              | sed -E 's/.*product="([^"]*)"(.*version="([^"]*)")?.*/\1 \3/; s/ +$//' \
              | sort -u || true)

  if [[ -z $versions ]]; then
    echo -e "${RED}[*]${NC} No service versions were found."
    return 0
  else
    echo -e "${GREEN}[*]${NC} Services detected:" >&2
    while IFS= read -r line; do
      echo -e "${CYAN} ├─ ${NC}${YELLOW}$line${NC}" >&2
    done <<<"$versions"
  fi

  echo "$versions" > $FOLDER_ROOT/services_versions.ejpt
}
