#!/usr/bin/env bash
# ============================================================
# WirelessGuard AI - Environment Setup Script
# AI Agent-Based Wireless Network Monitoring Framework
# For Kali Linux (Persistence USB)
# ============================================================

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

PROJECT_DIR="/home/kali/Documents/wireless project"
VENV_DIR="${PROJECT_DIR}/venv"
LOG_FILE="${PROJECT_DIR}/logs/setup.log"

banner() {
    echo -e "${CYAN}"
    echo "╔══════════════════════════════════════════════════════════╗"
    echo "║     WirelessGuard AI - Setup & Installation             ║"
    echo "║     AI Agent Wireless Network Monitoring Framework      ║"
    echo "║     Kali Linux Edition                                  ║"
    echo "╚══════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

log() {
    local level="$1"
    shift
    local msg="$*"
    local timestamp
    timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    echo -e "${timestamp} [${level}] ${msg}" | tee -a "$LOG_FILE"
}

info()    { log "INFO"    "${GREEN}$*${NC}"; }
warn()    { log "WARN"    "${YELLOW}$*${NC}"; }
error()   { log "ERROR"   "${RED}$*${NC}"; }

check_root() {
    if [[ $EUID -ne 0 ]]; then
        warn "Some features require root. Run with sudo for full functionality."
        warn "Continuing without root - some setup steps may be skipped."
        IS_ROOT=false
    else
        IS_ROOT=true
    fi
}

check_disk_space() {
    info "Checking disk space..."
    local available
    available=$(df -BG "$PROJECT_DIR" | awk 'NR==2 {print $4}' | tr -d 'G')
    if (( available < 5 )); then
        warn "Less than 5GB available. Space: ${available}GB"
        warn "Python dependencies may require additional space."
    else
        info "Available disk space: ${available}GB"
    fi
}

install_system_deps() {
    info "Installing system dependencies..."
    if [[ "$IS_ROOT" == true ]]; then
        apt-get update -qq
        apt-get install -y -qq \
            kismet \
            aircrack-ng \
            wireshark-common \
            tshark \
            python3 \
            python3-pip \
            python3-venv \
            python3-dev \
            net-tools \
            wireless-tools \
            iw \
            macchanger \
            curl \
            jq \
            sqlite3 \
            libpcap-dev 2>&1 | tail -5
        info "System dependencies installed."
    else
        warn "Skipping system package installation (not root)."
        warn "Ensure kismet, aircrack-ng, tshark are installed."
    fi
}

setup_python_env() {
    info "Setting up Python virtual environment..."
    if [[ ! -d "$VENV_DIR" ]]; then
        python3 -m venv "$VENV_DIR"
        info "Virtual environment created at ${VENV_DIR}"
    else
        info "Virtual environment already exists."
    fi

    source "${VENV_DIR}/bin/activate"

    info "Upgrading pip..."
    pip install --upgrade pip -q

    info "Installing Python dependencies..."
    pip install -r "${PROJECT_DIR}/requirements.txt" -q
    info "Python dependencies installed."
}

check_gemini_api_key() {
    info "Checking Gemini API key configuration..."
    local env_file="${PROJECT_DIR}/.env"
    if [[ -f "$env_file" ]]; then
        if grep -q "GEMINI_API_KEY=" "$env_file" 2>/dev/null; then
            local key_val
            key_val=$(grep "GEMINI_API_KEY=" "$env_file" | head -1 | cut -d'=' -f2)
            if [[ -n "$key_val" && "$key_val" != "your_gemini_api_key_here" ]]; then
                info "Gemini API key is configured in .env"
            else
                warn "Gemini API key not set. Edit .env and add your key:"
                warn "  GEMINI_API_KEY=your_actual_api_key"
            fi
        else
            warn "GEMINI_API_KEY not found in .env file."
        fi
    else
        warn ".env file not found. Create it with your Gemini API key:"
        warn "  echo 'GEMINI_API_KEY=your_key' > ${env_file}"
    fi
}

check_gemini_model() {
    info "LLM: Using Google Gemini 2.0 Flash (cloud API)."
    info "No local model download required."
    info "Ensure GEMINI_API_KEY is set in .env file."
}

setup_kismet() {
    info "Configuring Kismet..."
    if [[ "$IS_ROOT" == true ]]; then
        # Add kali user to kismet group
        usermod -aG kismet kali 2>/dev/null || true

        # Create kismet override config for API access
        local kismet_conf="/etc/kismet/kismet_httpd.conf"
        if [[ -f "$kismet_conf" ]]; then
            info "Kismet HTTP config found."
        fi
        info "Kismet configured. API available at http://localhost:2501"
    else
        warn "Skipping Kismet configuration (not root)."
    fi
}

setup_monitor_mode() {
    info "Detecting wireless interfaces..."
    local ifaces
    ifaces=$(iw dev 2>/dev/null | awk '/Interface/{print $2}' || echo "")

    if [[ -z "$ifaces" ]]; then
        warn "No wireless interfaces detected."
        warn "Connect a wireless adapter and run setup again."
        return
    fi

    info "Detected wireless interfaces: ${ifaces}"

    if [[ "$IS_ROOT" == true ]]; then
        local primary_iface
        primary_iface=$(echo "$ifaces" | head -1)
        info "Primary interface: ${primary_iface}"
        info "To enable monitor mode, run:"
        info "  sudo airmon-ng start ${primary_iface}"
        info "Monitor mode interface will typically be: ${primary_iface}mon"
    fi
}

create_directories() {
    info "Creating project directories..."
    mkdir -p "${PROJECT_DIR}"/{data/{kismet,wireshark,aircrack,processed},logs}
    info "Directories created."
}

verify_installation() {
    info "Verifying installation..."
    local all_ok=true

    # Check tools
    for tool in kismet tshark aircrack-ng iw; do
        if command -v "$tool" &>/dev/null; then
            info "  ✓ ${tool} found: $(which $tool)"
        else
            warn "  ✗ ${tool} not found"
            all_ok=false
        fi
    done

    # Check Python env
    if [[ -f "${VENV_DIR}/bin/python3" ]]; then
        info "  ✓ Python venv ready"
    else
        warn "  ✗ Python venv missing"
        all_ok=false
    fi

    # Check Gemini API key
    local env_file="${PROJECT_DIR}/.env"
    if [[ -f "$env_file" ]] && grep -q "GEMINI_API_KEY=" "$env_file" 2>/dev/null; then
        info "  ✓ Gemini API key configured"
    else
        warn "  ✗ Gemini API key not configured (edit .env)"
    fi

    if [[ "$all_ok" == true ]]; then
        echo ""
        info "============================================"
        info "  Setup completed successfully!"
        info "============================================"
        echo ""
        info "To start the system:"
        info "  1. Activate venv:  source ${VENV_DIR}/bin/activate"
        info "  2. Set API key:    Edit .env with your Gemini API key"
        info "  3. Start Kismet:   sudo kismet (in background)"
        info "  4. Enable monitor: sudo airmon-ng start wlan0"
        info "  5. Run framework:  sudo python3 ${PROJECT_DIR}/main.py"
        echo ""
    else
        warn "Setup completed with warnings. Review messages above."
    fi
}

# ---- Main ----
main() {
    banner
    mkdir -p "${PROJECT_DIR}/logs"
    touch "$LOG_FILE"

    check_root
    check_disk_space
    create_directories
    install_system_deps
    setup_python_env
    check_gemini_api_key
    check_gemini_model
    setup_kismet
    setup_monitor_mode
    verify_installation
}

main "$@"
