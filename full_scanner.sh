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

declare -A SCRIPTS_PER_SERVICE=(
  [ftp]="ftp-anon,ftp-bounce,ftp-syst,ftp-vsftpd-backdoor,ftp-proftpd-backdoor,ftp-vuln-cve2010-4221"
  [ssh]="ssh2-enum-algos,ssh-auth-methods,ssh-hostkey"
  [telnet]="telnet-encryption,telnet-ntlm-info"
  [smtp]="smtp-commands,smtp-enum-users,smtp-open-relay,smtp-vuln-cve2010-4344,smtp-vuln-cve2011-1720,smtp-vuln-cve2011-1764"
  [domain]="dns-zone-transfer,dns-brute,dns-nsid,dns-recursion"
  [http]="http-title,http-headers,http-methods,http-enum,http-robots.txt,http-server-header,http-waf-detect,http-git,http-shellshock,http-vuln-cve2017-5638,http-webdav-scan,http-wordpress-enum,http-trace"
  [https]="http-title,http-headers,http-methods,http-enum,http-robots.txt,http-server-header,http-waf-detect,http-git,http-shellshock,http-vuln-cve2017-5638,http-webdav-scan,http-wordpress-enum,http-trace"
  [microsoft-ds]="smb-os-discovery,smb-protocols,smb-security-mode,smb-enum-*,smb-vuln-*,smb-double-pulsar-backdoor"
  [netbios-ssn]="smb-os-discovery,smb-protocols,smb-security-mode,smb-enum-*,smb-vuln-*,smb-double-pulsar-backdoor"
  [snmp]="snmp-sysdescr,snmp-info,snmp-processes,snmp-netstat,snmp-win32-users,snmp-win32-shares,snmp-win32-software"
  [ms-sql-s]="ms-sql-info,ms-sql-empty-password,ms-sql-config,ms-sql-tables"
  [oracle]="oracle-sid-brute,oracle-tns-version"
  [mysql]="mysql-info,mysql-empty-password,mysql-enum,mysql-users,mysql-databases,mysql-variables,mysql-vuln-cve2012-2122"
  [ms-wbt-server]="rdp-enum-encryption,rdp-ntlm-info,rdp-vuln-ms12-020"
  [postgresql]="pgsql-brute"
  [vnc]="vnc-info,realvnc-auth-bypass"
)

nmap_script_per_service_scan()
{
  # Target IP
  local target="${1:-}"
  # XML with services info from previous scanner
  local services_xml="$FOLDER_ROOT/scans/nmap/services_scan.xml"
  # Individual port, service, scripts and output xml
  local port service scripts xml

  echo -e "${CYAN}[*]${NC} ${PURPLE}Scanning each port with nmap scripts on target machine...${NC}"

  # XML Parser to obtain port:service pairs from the service scan
  while IFS=: read -r port service; do
    # Try to match by service name first, fallback to port number
    scripts="${SCRIPTS_PER_SERVICE[$service]:-${SCRIPTS_PER_PORT[$port]:-}}"

    if [[ -z $scripts ]]; then
      echo -e "${CYAN} ├─ ${NC}${ORANGE}[$port/$service]${NC} No scripts were asigned."
      continue
    fi

    xml="$FOLDER_ROOT/scans/nmap/script_${port}.xml"

    echo -e "${CYAN} ├─ ${NC}${ORANGE}[Port $port - $service]${NC} Launching: $scripts"
    echo -e "${CYAN}     ==================== ${NC}"

    nmap -p "$port" --script "$scripts" -T4 --min-rate 1000 -oX "$xml" "$target" \
      | sed "s/^/ ${CYAN}├─${NC} /"

    echo -e "${CYAN}     ==================== ${NC}"
  done < <(xmllint --xpath '//port[state/@state="open"]' "$services_xml" 2>/dev/null \
            | grep -oP 'portid="\K\d+|(?<=service name=")[^"]*' \
            | paste -d: - -)

  echo -e "${GREEN}[*]${NC} Script scan completado."
}

ftp_scan()
{
  # Target IP
  local target="${1:-}"


}
