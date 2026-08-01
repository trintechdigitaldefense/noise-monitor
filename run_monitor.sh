#!/bin/bash

# ==============================================================================
# TRINTECH DIGITAL DEFENSE — ACTIVE AUDITOR v3.2
# Throttle-Controlled Mobile Network Scanner
# ==============================================================================

RED='\033[1;31m'
GREEN='\033[1;32m'
YELLOW='\033[1;33m'
CYAN='\033[1;36m'
NC='\033[0m'

echo -e "${CYAN}"
cat << "EOF"
╔══════════════════════════════════════════════════════════╗
║     TRINTECH DIGITAL DEFENSE — ACTIVE AUDITOR v3.2       ║
║        Mobile-Optimized Network Discovery Scan           ║
╚══════════════════════════════════════════════════════════╝
EOF
echo -e "${NC}"

if ! command -v nmap &> /dev/null; then
    echo -e "${RED}[!] Nmap is not installed. Please run: apt install nmap${NC}"
    exit 1
fi

echo -e "[*] Select Audit Mode:"
echo -e "    1) Subnet Sweep (Filters for TRUE open ports only)"
echo -e "    2) Deep Port Scan on a Target Host (Throttled for stability)"
read -p "[?] Enter mode [1 or 2]: " MODE

if [ "$MODE" == "1" ]; then
    read -p "[?] Enter subnet (e.g., 192.168.1.0/24): " SUBNET
    echo -e "\n${YELLOW}[+] Initiating True-Positive Sweep on $SUBNET...${NC}"
    echo -e "[*] Filtering out ghost hosts. This will only show IPs with open web/ssh ports."
    
    # Added --open to ONLY show hosts that successfully complete the TCP handshake
    nmap --unprivileged -sT -p 22,80,443,8080 --open "$SUBNET" | grep -B 4 "open"
    
    echo -e "\n${GREEN}[*] Subnet discovery complete.${NC}"

elif [ "$MODE" == "2" ]; then
    read -p "[?] Enter Target IP (Single IP recommended, e.g., 192.168.1.10): " TARGET
    
    SAFE_TARGET=$(echo "$TARGET" | sed 's/[^a-zA-Z0-9.]/_/g')
    REPORT_PATH="/tmp/trintech_audit_${SAFE_TARGET}.txt"

    echo -e "\n${YELLOW}[+] Initiating Throttled TCP Connect Scan on $TARGET...${NC}"
    echo -e "[*] Applying rate limits to prevent Android SO_ERROR socket crashes."
    
    # Removed -T4. Added --max-rate to prevent flooding the PRoot network stack.
    nmap --unprivileged -sT -sV -Pn --max-rate 100 --max-retries 2 -p 1-1000 "$TARGET" -oN "$REPORT_PATH"
    
    if [ -f "$REPORT_PATH" ]; then
        echo -e "\n${CYAN}================ SCAN RESULTS ================${NC}"
        cat "$REPORT_PATH" | grep -E "^[0-9]+/tcp"
        echo -e "${CYAN}==============================================${NC}"
        echo -e "${GREEN}[+] Full scan report saved to: $REPORT_PATH${NC}"
    else
        echo -e "${RED}[!] Scan execution encountered an issue. No report written.${NC}"
    fi
else
    echo -e "${RED}[!] Invalid selection.${NC}"
fi

