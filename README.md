# WirelessGuard AI

### AI-Powered Wireless Network Security Monitoring Framework

An autonomous wireless network monitoring system powered by **Google Gemini 2.0 Flash** that orchestrates **Kismet**, **Aircrack-ng**, and **Wireshark (tshark)** to provide continuous security analysis, anomaly detection, autonomous response, and natural-language querying — built for **Kali Linux**.

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-blue?logo=python" />
  <img src="https://img.shields.io/badge/LLM-Gemini%202.0%20Flash-orange?logo=google" />
  <img src="https://img.shields.io/badge/Platform-Kali%20Linux-557C94?logo=kalilinux" />
  <img src="https://img.shields.io/badge/Dashboard-Flask%20%2B%20SocketIO-green?logo=flask" />
  <img src="https://img.shields.io/badge/Database-SQLite-003B57?logo=sqlite" />
  <img src="https://img.shields.io/badge/License-Educational-lightgrey" />
</p>

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Features](#features)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Configuration](#configuration)
- [Usage](#usage)
- [Web Dashboard](#web-dashboard)
- [Natural Language Query](#natural-language-query)
- [Autonomous Response Engine](#autonomous-response-engine)
- [Project Structure](#project-structure)
- [How It Works](#how-it-works)
- [Database Schema](#database-schema)
- [API Reference](#api-reference)
- [Security Considerations](#security-considerations)
- [Troubleshooting](#troubleshooting)
- [Acknowledgments](#acknowledgments)

---

## Overview

WirelessGuard AI is a comprehensive wireless network security monitoring framework designed for penetration testers, security researchers, and network administrators. It uses an **AI agent architecture** with Google Gemini to:

1. **Collect** wireless data from Kismet REST API, tshark packet capture, and airodump-ng scanning — simultaneously
2. **Preprocess** and correlate data across all three sources for unified analysis
3. **Detect** anomalies using 11+ statistical and rule-based detection algorithms
4. **Analyze** findings with an AI agent powered by Google Gemini 2.0 Flash (with graceful fallback to rule-based analysis)
5. **Respond** autonomously with a 3-tier safety model — observe, auto-remediate, or request human approval
6. **Query** monitoring data conversationally using natural language (ChatGPT-style interface with multi-turn memory)
7. **Report** findings as professional PDF security reports
8. **Visualize** everything on a real-time web dashboard with 8 interactive charts

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────────┐
│                         WirelessGuard AI                             │
├──────────────────────────────────────────────────────────────────────┤
│                                                                      │
│  ┌────────────┐  ┌─────────────┐  ┌─────────────┐                  │
│  │   Kismet    │  │  Wireshark   │  │  Aircrack   │   Collectors    │
│  │  REST API   │  │   (tshark)   │  │ (airodump)  │                 │
│  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘                  │
│         └────────────────┼────────────────┘                          │
│                          │                                           │
│                ┌─────────▼──────────┐                                │
│                │   Preprocessor &   │   Data Fusion & Correlation    │
│                │    Summarizer      │                                │
│                └─────────┬──────────┘                                │
│                          │                                           │
│         ┌────────────────┼────────────────┐                          │
│         │                │                │                           │
│  ┌──────▼───────┐ ┌──────▼──────┐ ┌──────▼────────┐                │
│  │   Anomaly    │ │  AI Agent   │ │   Response    │                 │
│  │  Detector    │ │   (Gemini)  │ │   Engine      │                 │
│  │ (11+ algos)  │ │  + Memory   │ │ (3-tier)      │                 │
│  └──────┬───────┘ └──────┬──────┘ └──────┬────────┘                 │
│         └────────────────┼────────────────┘                          │
│                          │                                           │
│     ┌────────────────────┼────────────────────┐                      │
│     │                    │                    │                       │
│  ┌──▼──────────┐  ┌──────▼──────┐  ┌─────────▼──────┐              │
│  │ Alert       │  │  SQLite DB  │  │  Web Dashboard  │              │
│  │ Manager     │  │ (9 tables)  │  │  (Flask+WS)     │              │
│  └─────────────┘  └─────────────┘  └────────────────┘               │
│                                                                      │
│  ┌──────────────┐  ┌──────────────┐                                 │
│  │ NL Query     │  │ PDF Report   │   Add-on Modules                │
│  │ (ChatGPT UI) │  │ Generator    │                                 │
│  └──────────────┘  └──────────────┘                                 │
│                                                                      │
└──────────────────────────────────────────────────────────────────────┘
```

---

## Features

### Data Collection
- **Kismet Integration** — REST API polling for AP discovery, device tracking, channel analysis, alert monitoring; automatic fallback to log file parsing when API is unavailable
- **Wireshark/TShark Integration** — Live packet capture, protocol statistics, deauthentication frame counting, EAPOL handshake detection, DNS query logging, conversation analysis
- **Aircrack-ng Integration** — Network scanning via airodump-ng, encryption strength scoring, client association mapping, monitor mode management

### AI Agent (Gemini 2.0 Flash)
- **Structured analysis** with specialized wireless security prompts
- **Agent tool framework** — modular tools for encryption analysis, deauth detection, rogue AP identification
- **Memory system** — short-term (recent scans), long-term (historical patterns), and baseline (statistical norms)
- **Graceful fallback** — full rule-based analysis when the LLM is unavailable

### Anomaly Detection (11+ Algorithms)
- Deauthentication flood detection
- Unusual traffic volume (statistical deviation)
- Beacon flood detection
- DNS tunneling detection
- Weak encryption alerts (WEP/Open/WPA)
- Rogue AP detection
- Evil twin detection (SSID spoofing with different encryption)
- New/unknown device tracking
- Signal strength anomalies
- Cross-source correlation (multi-signal threat confirmation)
- EAPOL replay detection

### Autonomous Response Engine
Three-tier safety model:

| Level | Trigger | Action |
|-------|---------|--------|
| **Observe & Log** | All findings | Record to DB, no intervention |
| **Auto-Remediate** | LOW/MEDIUM severity | Execute response automatically |
| **Approval Required** | HIGH/CRITICAL severity | Dashboard notification, wait for human approval before executing |

### Natural Language Query (ChatGPT-Style)
- Ask questions about your monitoring data in plain English
- **LLM intent classification** routes queries into 6 classes: `greeting`, `data_query`, `analysis`, `explanation`, `how_to`, `general`
- Automatic **natural-language → SQL** translation via Gemini
- **Multi-turn conversation memory** — follow-ups like "show me more" or "which of those are critical?" work seamlessly
- In-chat **Chart.js visualizations** (bar, doughnut, line, pie)
- Persistent **chat history** with sidebar session management

### PDF Security Reports
- Professional pen-test-style wireless security assessment reports
- Executive summary, risk matrix, detailed findings with evidence
- Encryption distribution charts, device inventory, recommendation tables
- Generated on-demand from the dashboard

### Alerting
- Five severity levels: **CRITICAL**, **HIGH**, **MEDIUM**, **LOW**, **INFO**
- Cooldown system to prevent alert fatigue
- Rich console output with color-coded panels
- File-based logging + real-time dashboard push via WebSocket
- Alert acknowledgment from the dashboard

### Web Dashboard (Real-Time)
- 9-page single-page application with dark theme
- Real-time updates via Socket.IO (WebSocket)
- 8 interactive Chart.js charts (risk timeline, encryption distribution, severity breakdown, device trends, finding types, alert history, top devices, session overview)
- AI analysis insights display
- Full chat interface with persistent sessions
- Response action approval workflow
- Report generation UI

### Persistence
- **SQLite** database (WAL mode) with 9 tables
- Survives restarts — all cycles, findings, alerts, devices, chat history, and response actions are persisted
- Historical data querying via API and NL query interface

---

## Prerequisites

| Requirement | Details |
|-------------|---------|
| **OS** | Kali Linux (recommended) or Debian-based Linux with wireless tools |
| **Python** | 3.10 or higher |
| **Root access** | Required for wireless monitoring (monitor mode, packet capture) |
| **Wireless adapter** | Must support monitor mode |
| **Gemini API key** | Free tier at [aistudio.google.com/apikey](https://aistudio.google.com/apikey) |

### Required Tools

| Tool | Purpose | Install |
|------|---------|---------|
| Kismet | Wireless device discovery & tracking | `sudo apt install kismet` |
| tshark | Packet capture & protocol analysis | `sudo apt install tshark` |
| aircrack-ng | Network scanning & encryption assessment | `sudo apt install aircrack-ng` |
| iw | Wireless interface management | `sudo apt install iw` |
| sqlite3 | Database inspection (optional) | `sudo apt install sqlite3` |

---

## Installation

### Quick Start

```bash
# 1. Clone the repository
git clone https://github.com/Kavin-A-S/wireless_nw_monitoring.git
cd wireless_nw_monitoring

# 2. Run the automated setup script
sudo chmod +x setup.sh
sudo ./setup.sh

# 3. Set your Gemini API key
echo 'GEMINI_API_KEY=your_api_key_here' > .env

# 4. Activate the virtual environment
source venv/bin/activate

# 5. Start the monitoring system
sudo -E python3 main.py
```

### Manual Installation

```bash
# 1. Install system dependencies
sudo apt update && sudo apt install -y \
    kismet tshark aircrack-ng python3-pip python3-venv \
    iw wireless-tools macchanger sqlite3 libpcap-dev

# 2. Create and activate virtual environment
python3 -m venv venv
source venv/bin/activate

# 3. Install Python dependencies
pip install -r requirements.txt

# 4. Create the .env file
echo 'GEMINI_API_KEY=your_api_key_here' > .env

# 5. Start Kismet (in a separate terminal)
sudo kismet

# 6. Launch WirelessGuard AI
sudo -E python3 main.py
```

> **Note:** The `-E` flag preserves environment variables (including `GEMINI_API_KEY`) when using `sudo`.

---

## Configuration

Edit `config/config.yaml` to customize the system:

```yaml
general:
  project_name: "WirelessGuard AI"
  monitoring_interval: 30          # Seconds between scan cycles

network:
  monitor_interface: "wlan0mon"    # Monitor mode interface
  managed_interface: "wlan0"       # Managed mode interface

kismet:
  enabled: true
  api_url: "http://localhost:2501"
  api_key: "your_kismet_api_key"

wireshark:
  capture_duration: 10             # Seconds per tshark capture
  max_packets: 1000

aircrack:
  scan_duration: 15                # Seconds per airodump scan

agent:
  llm_model: "gemini-2.0-flash"
  temperature: 0.3
  use_llm: true                    # Set false for rule-based only

dashboard:
  port: 5000
  host: "0.0.0.0"
```

### Wireless Interface Setup

```bash
# List wireless interfaces
iw dev

# Enable monitor mode
sudo airmon-ng start wlan0

# Update config.yaml with your monitor interface (usually wlan0mon)
```

---

## Usage

```bash
# Standard start
sudo -E python3 main.py

# Custom interface
sudo -E python3 main.py --interface wlan1mon

# Longer monitoring interval (60 seconds)
sudo -E python3 main.py --interval 60

# Run without dashboard
sudo -E python3 main.py --no-dashboard

# Custom config file
sudo -E python3 main.py --config /path/to/config.yaml

# Change dashboard port
sudo -E python3 main.py --port 8080

# Debug logging
sudo -E python3 main.py --log-level DEBUG
```

### CLI Options

| Option | Description | Default |
|--------|-------------|---------|
| `--config, -c` | Path to config file | `config/config.yaml` |
| `--interval, -i` | Monitoring interval (seconds) | `30` |
| `--interface` | Wireless interface | from config |
| `--no-dashboard` | Disable web dashboard | `false` |
| `--port, -p` | Dashboard port | `5000` |
| `--log-level` | Logging level | `INFO` |

### Stopping

Press **Ctrl+C** or send `SIGTERM`. The system performs a graceful shutdown — persists agent memory, saves state, and stops all collectors.

---

## Web Dashboard

Access at **http://localhost:5000** after starting the system.

### Pages

| Page | Description |
|------|-------------|
| **Overview** | Risk level indicator, network stats, AI insights, active alerts |
| **Alerts** | Full alert feed with severity badges, acknowledge buttons, filtering |
| **Devices** | Discovered devices table with encryption, signal, channel info |
| **Findings** | Categorized security findings from each analysis cycle |
| **Network** | Encryption distribution, channel usage, AP inventory |
| **History** | Historical charts — risk timeline, severity trends, device growth |
| **Query** | ChatGPT-style natural language query interface |
| **Reports** | Generate and download PDF security assessment reports |
| **Response** | View/approve/deny autonomous response actions |

---

## Natural Language Query

The **Query** page provides a ChatGPT-style conversational interface to explore your monitoring data:

```
You:  How many devices have been detected?
AI:   We have detected a total of 1,496 devices on the network.

You:  Which of those use weak encryption?
AI:   Of the 1,496 devices detected, several access points are using WPA encryption...
      [shows data table + chart]

You:  Tell me more about those WPA ones
AI:   As we discussed previously, several APs are using WPA encryption...
      [filters to WPA-only devices]

You:  What should I do to fix them?
AI:   Let's address those access points using WPA that we identified earlier.
      Here's a step-by-step guide...
```

**Key capabilities:**
- Understands follow-up questions ("those", "it", "show more", "break that down")
- Generates SQL automatically from natural language
- Returns data tables and Chart.js visualizations inline
- Supports security concept explanations, how-to guides, and general conversation
- Persistent chat sessions with full conversation history

---

## Autonomous Response Engine

The response engine watches for threats and can take autonomous action:

| Action Type | Example | Safety Level |
|-------------|---------|--------------|
| Log & Monitor | Record finding to database | Auto |
| Block Device | Deauth a rogue AP | Requires Approval |
| Channel Switch | Move away from interfered channel | Auto |
| Alert Escalation | Push notification for critical findings | Auto |
| Network Isolation | Isolate compromised segment | Requires Approval |

Pending actions appear in the dashboard **Response** page where operators can approve or deny them before execution.

---

## Project Structure

```
wireless_nw_monitoring/
│
├── main.py                          # Entry point & orchestrator (766 lines)
├── requirements.txt                 # Python dependencies
├── setup.sh                         # Automated Kali Linux setup script
├── .env                             # API keys (git-ignored)
├── .gitignore
├── README.md
│
├── config/
│   └── config.yaml                  # System configuration
│
├── collectors/                      # Data collection layer
│   ├── __init__.py
│   ├── base.py                      # Abstract base collector
│   ├── kismet_collector.py          # Kismet REST API + log fallback
│   ├── wireshark_collector.py       # TShark packet capture & analysis
│   └── aircrack_collector.py        # Airodump-ng network scanning
│
├── preprocessors/                   # Data fusion
│   ├── __init__.py
│   └── summarizer.py               # Multi-source data correlation
│
├── agent/                           # AI agent system
│   ├── __init__.py
│   ├── wireless_agent.py           # Main agent + Gemini LLM interface
│   ├── memory.py                   # Short/long-term agent memory
│   ├── prompts.py                  # LLM prompt templates
│   └── tools.py                    # Agent tool definitions
│
├── detection/                       # Anomaly detection
│   ├── __init__.py
│   └── anomaly_detector.py         # 11+ detection algorithms
│
├── alerting/                        # Alert management
│   ├── __init__.py
│   └── alert_manager.py            # Alert generation, cooldown, dispatch
│
├── database/                        # Persistence layer
│   ├── __init__.py
│   └── db.py                       # SQLite DB (9 tables, 930+ lines)
│
├── nlquery/                         # Natural language query engine
│   └── __init__.py                  # NL → SQL + intent classification
│
├── reports/                         # Report generation
│   └── __init__.py                  # PDF security report (ReportLab)
│
├── response/                        # Autonomous response
│   ├── __init__.py
│   └── response_engine.py          # 3-tier response engine
│
├── dashboard/                       # Web interface
│   ├── __init__.py
│   ├── app.py                      # Flask + SocketIO (33 routes)
│   ├── templates/
│   │   └── index.html              # SPA dashboard (950+ lines)
│   └── static/
│       ├── css/style.css           # Dark theme (1500+ lines)
│       └── js/dashboard.js         # Client-side logic (2100+ lines)
│
├── data/                            # Runtime data (git-ignored)
│   ├── processed/                   # Cycle summaries (JSON)
│   └── memory/                      # Agent memory persistence
│
└── logs/                            # Application logs (git-ignored)
    └── wirelessguard.log
```

---

## How It Works

### Monitoring Cycle

Each cycle (default 30 seconds) executes these phases:

```
┌─────────────┐    ┌──────────────┐    ┌─────────────┐    ┌──────────────┐
│  Collection  │───▶│ Preprocessing│───▶│  Detection   │───▶│   Analysis   │
│  (3 tools)   │    │ (data fusion)│    │ (11+ algos)  │    │ (AI + rules) │
└─────────────┘    └──────────────┘    └─────────────┘    └──────┬───────┘
                                                                  │
┌─────────────┐    ┌──────────────┐    ┌─────────────┐           │
│  Dashboard   │◀──│   Alerting   │◀──│   Response   │◀──────────┘
│  (real-time) │    │ (5 severity) │    │  (3-tier)    │
└─────────────┘    └──────────────┘    └─────────────┘
```

1. **Collection** — Kismet, tshark, and airodump-ng gather wireless data concurrently
2. **Preprocessing** — Raw data is correlated across sources, evil twins are detected, security indicators are computed
3. **Detection** — 11+ anomaly detection algorithms run statistical and rule-based checks
4. **Analysis** — AI agent performs deep analysis via Gemini LLM (with rule-based fallback)
5. **Response** — Response engine evaluates findings and takes/queues actions based on severity
6. **Alerting** — Alerts are generated with cooldowns, dispatched to console, log, and dashboard
7. **Dashboard** — Real-time WebSocket push updates all connected clients

### AI Agent Decision Flow

```
Input Data ──▶ Rule-Based Analysis ──▶ LLM Analysis (optional)
                                              │
                                       Risk Assessment
                                              │
                                  Findings + Recommendations
                                              │
                                   Memory Update + Alerts
```

The agent always performs rule-based analysis for reliability. When the LLM is available, it adds deeper insights, contextual analysis, and natural-language explanations.

---

## Database Schema

SQLite database at `data/wirelessguard.db` with WAL mode enabled:

| Table | Purpose | Key Columns |
|-------|---------|-------------|
| `cycles` | One row per monitoring cycle | `cycle_num`, `timestamp`, `risk_level`, `findings_count`, `anomalies_count`, `executive_summary`, `ai_insights` |
| `findings` | Security findings (FK → cycles) | `severity`, `type`, `title`, `description`, `recommendation`, `bssid`, `ssid` |
| `alerts` | Generated alerts (FK → cycles) | `alert_type`, `severity`, `title`, `description`, `acknowledged` |
| `devices` | Device snapshots per cycle (FK → cycles) | `mac`, `device_type`, `ssid`, `channel`, `encryption`, `signal` |
| `encryption_snap` | Encryption distribution per cycle | `protocol`, `count` |
| `response_actions` | Autonomous response actions | `action_type`, `target`, `status`, `requires_approval`, `result` |
| `chat_sessions` | NL query chat sessions | `title`, `created_at`, `updated_at` |
| `chat_messages` | Messages within sessions | `role`, `content`, `sql_query`, `data_json`, `chart_type` |
| `meta` | Key-value metadata store | `key`, `value` |

---

## API Reference

The dashboard exposes 33 REST endpoints + WebSocket events:

<details>
<summary><strong>Core APIs</strong></summary>

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/status` | GET | System status |
| `/api/analysis` | GET | Latest analysis results |
| `/api/collectors` | GET | Collector health status |
| `/api/agent` | GET | Agent state & memory |
| `/api/detector` | GET | Anomaly detector statistics |

</details>

<details>
<summary><strong>Alert APIs</strong></summary>

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/alerts` | GET | Active alerts list |
| `/api/alerts/summary` | GET | Alert count by severity |
| `/api/alerts/<id>/acknowledge` | POST | Acknowledge an alert |

</details>

<details>
<summary><strong>History APIs</strong></summary>

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/history/stats` | GET | Aggregate statistics |
| `/api/history/cycles` | GET | Cycle history (paginated) |
| `/api/history/severity` | GET | Severity distribution over time |
| `/api/history/encryption` | GET | Encryption trends |
| `/api/history/devices` | GET | Device count over time |
| `/api/history/top-devices` | GET | Most-seen devices |
| `/api/history/alerts` | GET | Alert history |
| `/api/history/risk-timeline` | GET | Risk level timeline |
| `/api/history/finding-types` | GET | Finding type breakdown |
| `/api/history/sessions` | GET | Monitoring session list |
| `/api/history/db-info` | GET | Database metadata & size |

</details>

<details>
<summary><strong>NL Query & Chat APIs</strong></summary>

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/query` | POST | Natural language query (`{question, session_id}`) |
| `/api/chat/sessions` | GET | List chat sessions |
| `/api/chat/sessions/<id>/messages` | GET | Get session messages |
| `/api/chat/sessions/<id>` | DELETE | Delete a session |
| `/api/chat/sessions/<id>/title` | PUT | Rename a session |

</details>

<details>
<summary><strong>Response & Report APIs</strong></summary>

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/report/generate` | POST | Generate PDF report |
| `/api/report/status` | GET | Report generation status |
| `/api/response/pending` | GET | Pending response actions |
| `/api/response/all` | GET | All response actions |
| `/api/response/summary` | GET | Response action summary |
| `/api/response/<id>/approve` | POST | Approve a pending action |
| `/api/response/<id>/deny` | POST | Deny a pending action |
| `/api/response/history` | GET | Response action history |

</details>

---

## Security Considerations

1. **Root required** — Wireless monitoring tools need root access. Only use on authorized networks.
2. **API key security** — The Gemini API key is stored in `.env` (git-ignored). Never commit secrets.
3. **Authorized use only** — Only monitor networks you own or have explicit written authorization to test.
4. **Data privacy** — Captured wireless data is stored locally in `data/`. Summaries are sent to Google's Gemini API for analysis.
5. **Dashboard binding** — Defaults to `0.0.0.0:5000`. Bind to `127.0.0.1` in production or use SSH tunneling.
6. **Kismet API key** — Set a strong API key in Kismet's config (`~/.kismet/kismet_httpd.conf`).

---

## Troubleshooting

<details>
<summary><strong>No wireless interface detected</strong></summary>

```bash
iw dev                                    # List wireless interfaces
iw phy phy0 info | grep monitor           # Check monitor mode support
sudo airmon-ng start wlan0                # Enable monitor mode
```
</details>

<details>
<summary><strong>Gemini API errors</strong></summary>

```bash
cat .env                                  # Verify API key is set
# Test the key:
curl "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash?key=YOUR_KEY"
ping -c1 generativelanguage.googleapis.com  # Check connectivity
```
</details>

<details>
<summary><strong>Kismet connection refused</strong></summary>

```bash
sudo kismet                               # Start Kismet
curl http://localhost:2501/system/status.json  # Check if listening
# Set API key in ~/.kismet/kismet_httpd.conf
```
</details>

<details>
<summary><strong>Dashboard not loading</strong></summary>

```bash
ss -tlnp | grep 5000                      # Check port availability
sudo -E python3 main.py --port 8080       # Try different port
```
</details>

<details>
<summary><strong>Permission denied</strong></summary>

```bash
sudo -E python3 main.py                   # Run with sudo + env
sudo usermod -aG kismet $USER             # Or add to kismet group
```
</details>

### Logs

```bash
tail -f logs/wirelessguard.log            # Live log stream
```

---

## Acknowledgments

- [Kismet](https://www.kismetwireless.net/) — Wireless network detector and sniffer
- [Aircrack-ng](https://www.aircrack-ng.org/) — WiFi security auditing tools suite
- [Wireshark/TShark](https://www.wireshark.org/) — Network protocol analyzer
- [Google Gemini](https://ai.google.dev/) — Fast, capable LLM API
- [Flask](https://flask.palletsprojects.com/) — Python web framework
- [Socket.IO](https://socket.io/) — Real-time bidirectional communication
- [Chart.js](https://www.chartjs.org/) — JavaScript charting library
- [ReportLab](https://www.reportlab.com/) — PDF generation for Python

---

<p align="center"><em>Built for educational and authorized security research purposes only.</em></p>
