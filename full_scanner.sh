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

  echo -e "${CYAN}[*]${NC} ${PURPLE}Scanning ports on target machine...${NC}"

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

  echo -e "${CYAN}[*]${NC} ${PURPLE}Scanning services on target machine...${NC}"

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

# --- Script Bank Per Port for Port & Service Scan --- #

declare -A SCRIPTS_PER_PORT=(
  [21]="ftp-anon,ftp-bounce,ftp-syst,ftp-vsftpd-backdoor,ftp-proftpd-backdoor,ftp-vuln-cve2010-4221"
  [22]="ssh2-enum-algos,ssh-auth-methods,ssh-hostkey"
  [23]="telnet-encryption,telnet-ntlm-info"
  [25]="smtp-commands,smtp-enum-users,smtp-open-relay,smtp-vuln-cve2010-4344,smtp-vuln-cve2011-1720,smtp-vuln-cve2011-1764"
  [53]="dns-zone-transfer,dns-brute,dns-nsid,dns-recursion"
  [80]="http-title,http-headers,http-methods,http-enum,http-robots.txt,http-server-header,http-waf-detect,http-git,http-shellshock,http-vuln-cve2017-5638,http-webdav-scan,http-wordpress-enum,http-trace"
  [139]="smb-os-discovery,smb-protocols,smb-security-mode,smb-enum-*,smb-vuln-*,smb-double-pulsar-backdoor"
  [161]="snmp-sysdescr,snmp-info,snmp-processes,snmp-netstat,snmp-win32-users,snmp-win32-shares,snmp-win32-software"
  [443]="http-title,http-headers,http-methods,http-enum,http-robots.txt,http-server-header,http-waf-detect,http-git,http-shellshock,http-vuln-cve2017-5638,http-webdav-scan,http-wordpress-enum,http-trace"
  [445]="smb-os-discovery,smb-protocols,smb-security-mode,smb-enum-*,smb-vuln-*,smb-double-pulsar-backdoor"
  [1433]="ms-sql-info,ms-sql-empty-password,ms-sql-config,ms-sql-tables"
  [1521]="oracle-sid-brute,oracle-tns-version"
  [3306]="mysql-info,mysql-empty-password,mysql-enum,mysql-users,mysql-databases,mysql-variables,mysql-vuln-cve2012-2122"
  [3389]="rdp-enum-encryption,rdp-ntlm-info,rdp-vuln-ms12-020"
  [5432]="pgsql-brute"
  [5900]="vnc-info,realvnc-auth-bypass"
  [8080]="http-title,http-headers,http-methods,http-enum,http-robots.txt,http-server-header,http-waf-detect,http-git,http-shellshock,http-vuln-cve2017-5638,http-webdav-scan,http-wordpress-enum,http-trace"
)

nmap_script_per_service_scan()
{
  # Target IP
  local target="${1:-}"
  # Get ports from previous scanner
  local ports="$(cat $FOLDER_ROOT/ports.ejpt)"
  # Individual port and its scripts
  local port scripts xml

  echo -e "${CYAN}[*]${NC} ${PRUPLE}Scanning each port with nmap scripts on target machine...${NC}"

  for port in ${ports//,/ }; do
    scripts="${SCRIPTS_PER_PORT[$port]:-}"

    if [[ -z $scripts ]]; then
      echo -e "${CYAN} ├─ ${NC}${ORANGE}[$port]${NC} No scripts were asigned."
      continue
    fi

    xml="$FOLDER_ROOT/scans/nmap/script_${port}.xml"

    echo -e "${CYAN} ├─ ${NC}${ORANGE}[Port $port]${NC} Launching: $scripts"
    echo -e "${CYAN}     ==================== ${NC}"

    nmap -p "$port" --script "$scripts" -T4 --min-rate 1000 -oX "$xml" "$target" \
      | sed "s/^/ ${CYAN}├─${NC} /"

    echo -e "${CYAN}     ==================== ${NC}"
  done

  echo -e "${GREEN}[*]${NC} Script scan completado para los puertos: $ports"
}
