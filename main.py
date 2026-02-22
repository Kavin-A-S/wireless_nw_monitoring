#!/usr/bin/env python3
"""
WirelessGuard AI - Main Entry Point
AI Agent-Based Wireless Network Monitoring Framework
Using Kismet, Aircrack-ng, Wireshark, and Google ADK

This is the central orchestrator that:
1. Loads configuration
2. Initializes all collectors (Kismet, Wireshark, Aircrack-ng)
3. Sets up the AI agent with local LLM
4. Runs the continuous monitoring loop
5. Launches the web dashboard
"""

import argparse
import json
import logging
import os
import signal
import sys
import threading
import time
from datetime import datetime
from typing import Any, Dict, Optional

import yaml

# Load environment variables from .env file
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass  # python-dotenv not installed, rely on os env vars

# ============================================================
# Project imports (deferred to allow startup without optional deps)
# ============================================================
def _lazy_import_modules():
    """Import project modules. Called after logging is configured."""
    # These are imported at call-time so missing optional packages
    # (e.g. flask) don't crash the entire application on startup.
    global KismetCollector, WiresharkCollector, AircrackCollector
    global KismetFallbackCollector, DataPreprocessor, WirelessGuardAgent
    global AnomalyDetector, AlertManager, create_dashboard, push_update
    global WirelessGuardDB, ResponseEngine, NLQueryEngine, ReportGenerator

    from collectors import KismetCollector, WiresharkCollector, AircrackCollector
    from collectors.kismet_collector import KismetFallbackCollector
    from preprocessors import DataPreprocessor
    from agent import WirelessGuardAgent
    from detection import AnomalyDetector
    from alerting import AlertManager
    from database import WirelessGuardDB
    from response import ResponseEngine

    # Optional: NL Query engine
    try:
        from nlquery import NLQueryEngine
    except ImportError:
        NLQueryEngine = None  # type: ignore
        logging.getLogger("wirelessguard.main").warning(
            "NL Query module not available."
        )

    # Optional: PDF Report generator
    try:
        from reports import ReportGenerator
    except ImportError:
        ReportGenerator = None  # type: ignore
        logging.getLogger("wirelessguard.main").warning(
            "Report generator not available."
        )

    try:
        from dashboard.app import create_dashboard, push_update
    except ImportError:
        create_dashboard = None  # type: ignore
        push_update = None  # type: ignore
        logging.getLogger("wirelessguard.main").warning(
            "Flask not installed — dashboard disabled."
        )


# ============================================================
# Logging Setup
# ============================================================
def setup_logging(log_level: str = "INFO", log_dir: str = "logs"):
    """Configure logging with Rich handler if available."""
    os.makedirs(log_dir, exist_ok=True)

    log_format = "%(asctime)s [%(name)s] %(levelname)s: %(message)s"
    date_format = "%Y-%m-%d %H:%M:%S"

    # File handler
    file_handler = logging.FileHandler(
        os.path.join(log_dir, "wirelessguard.log"), mode="a"
    )
    file_handler.setFormatter(logging.Formatter(log_format, datefmt=date_format))

    # Console handler
    try:
        from rich.logging import RichHandler
        console_handler = RichHandler(
            rich_tracebacks=True,
            show_time=True,
            show_path=False,
        )
    except ImportError:
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(
            logging.Formatter(log_format, datefmt=date_format)
        )

    logging.basicConfig(
        level=getattr(logging, log_level.upper(), logging.INFO),
        handlers=[console_handler, file_handler],
    )

    # Reduce noise from libraries
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("requests").setLevel(logging.WARNING)
    logging.getLogger("werkzeug").setLevel(logging.WARNING)


# ============================================================
# Configuration
# ============================================================
def load_config(config_path: str) -> Dict[str, Any]:
    """Load configuration from YAML file."""
    with open(config_path, "r") as f:
        config = yaml.safe_load(f)
    return config


# ============================================================
# Main Application Class
# ============================================================
class WirelessGuardApp:
    """
    Main application orchestrator.
    Manages the entire monitoring lifecycle.
    """

    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.logger = logging.getLogger("wirelessguard.main")
        self.workspace_dir = config.get(
            "general", {}
        ).get("workspace_dir", os.getcwd())
        self.monitoring_interval = config.get("general", {}).get(
            "monitoring_interval", 30
        )

        self._running = False
        self._monitoring_thread: Optional[threading.Thread] = None
        self._socketio = None
        self._app = None

        # Initialize components
        self.logger.info("Initializing WirelessGuard AI components...")

        # Collectors
        self.kismet_collector = KismetCollector(
            config.get("kismet", {}), self.workspace_dir
        )
        self.kismet_fallback = KismetFallbackCollector(
            config.get("kismet", {}), self.workspace_dir
        )
        self.wireshark_collector = WiresharkCollector(
            config.get("wireshark", {}), self.workspace_dir
        )
        self.aircrack_collector = AircrackCollector(
            config.get("aircrack", {}), self.workspace_dir
        )

        # Preprocessor
        self.preprocessor = DataPreprocessor(config)

        # AI Agent
        self.agent = WirelessGuardAgent(config, self.workspace_dir)

        # Anomaly Detector
        self.anomaly_detector = AnomalyDetector(config)

        # Alert Manager
        self.alert_manager = AlertManager(config)

        # Database
        db_path = os.path.join(self.workspace_dir, "data", "wirelessguard.db")
        self.db = WirelessGuardDB(db_path)

        # Response Engine
        self.response_engine = ResponseEngine(config)
        self.response_engine.set_db(self.db)

        # NL Query Engine
        self.nl_query_engine = None
        if NLQueryEngine is not None:
            try:
                self.nl_query_engine = NLQueryEngine(self.db)
            except Exception as e:
                self.logger.warning(f"NL Query engine init failed: {e}")

        # PDF Report Generator
        self.report_generator = None
        if ReportGenerator is not None:
            try:
                self.report_generator = ReportGenerator(self.db)
            except Exception as e:
                self.logger.warning(f"Report generator init failed: {e}")

        self.logger.info("All components initialized")

    def start(self, dashboard: bool = True):
        """Start the monitoring system."""
        self.logger.info("=" * 60)
        self.logger.info("  WirelessGuard AI - Starting")
        self.logger.info("  AI Agent Wireless Network Monitoring Framework")
        self.logger.info("=" * 60)

        # Print banner
        self._print_banner()

        # Initialize agent
        self.agent.initialize()

        # Check tool availability
        self._check_tools()

        # Start monitoring loop
        self._running = True
        self._monitoring_thread = threading.Thread(
            target=self._monitoring_loop,
            daemon=True,
            name="MonitoringLoop",
        )

        # Start dashboard (before monitoring thread so early cycles can push)
        if (
            dashboard
            and self.config.get("dashboard", {}).get("enabled", True)
            and create_dashboard is not None
        ):
            # Initialize dashboard app and socketio before starting monitor
            self._init_dashboard()
            self._monitoring_thread.start()
            self._run_dashboard()
        else:
            # No dashboard — start monitoring and block in foreground
            self._monitoring_thread.start()
            self.logger.info(
                "Dashboard disabled. Running monitoring in foreground."
            )
            try:
                while self._running:
                    time.sleep(1)
            except KeyboardInterrupt:
                self.stop()

    def stop(self):
        """Stop the monitoring system."""
        self.logger.info("Shutting down WirelessGuard AI...")
        self._running = False

        if self._monitoring_thread and self._monitoring_thread.is_alive():
            self._monitoring_thread.join(timeout=10)

        # Cleanup response engine rules
        self.response_engine.cleanup()

        # Persist agent memory
        self.agent.memory.persist()

        self.logger.info("WirelessGuard AI stopped.")

    def _print_banner(self):
        """Print startup banner."""
        try:
            from rich.console import Console
            from rich.panel import Panel
            from rich.text import Text

            console = Console()
            banner_text = Text()
            banner_text.append("WirelessGuard AI\n", style="bold cyan")
            banner_text.append(
                "AI Agent Wireless Network Monitoring Framework\n",
                style="dim",
            )
            banner_text.append(
                "Kismet • Aircrack-ng • Wireshark • Gemini LLM\n\n",
                style="blue",
            )
            banner_text.append(
                f"Monitoring interval: {self.monitoring_interval}s\n",
                style="green",
            )
            banner_text.append(
                f"LLM Model: {self.config.get('agent', {}).get('llm_model', 'gemini-2.0-flash')}\n",
                style="green",
            )
            console.print(
                Panel(banner_text, title="[bold]System Startup[/bold]", border_style="cyan")
            )
        except ImportError:
            print("\n" + "=" * 50)
            print("  WirelessGuard AI")
            print("  AI Agent Wireless Network Monitoring")
            print("=" * 50 + "\n")

    def _check_tools(self):
        """Check availability of all required tools."""
        tools_status = {
            "Kismet": self.kismet_collector.check_availability(),
            "Kismet Fallback": self.kismet_fallback.check_availability(),
            "Wireshark (tshark)": self.wireshark_collector.check_availability(),
            "Aircrack-ng": self.aircrack_collector.check_availability(),
            "Gemini LLM": self.agent.llm_available,
        }

        self.logger.info("Tool Availability:")
        for tool, available in tools_status.items():
            status = "✓ Available" if available else "✗ Not available"
            level = logging.INFO if available else logging.WARNING
            self.logger.log(level, f"  {tool}: {status}")

        if not any([
            tools_status["Kismet"],
            tools_status["Wireshark (tshark)"],
            tools_status["Aircrack-ng"],
        ]):
            self.logger.warning(
                "No monitoring tools available! "
                "Running in demo/analysis-only mode."
            )

    def _monitoring_loop(self):
        """Main monitoring loop - runs continuously."""
        self.logger.info(
            f"Monitoring loop started (interval: {self.monitoring_interval}s)"
        )

        cycle = 0
        while self._running:
            cycle += 1
            try:
                self.logger.info(f"\n{'='*50}")
                self.logger.info(f"  Monitoring Cycle #{cycle}")
                self.logger.info(f"{'='*50}")

                start_time = time.time()

                # Step 1: Collect data from all tools
                kismet_data = self._collect_kismet()
                wireshark_data = self._collect_wireshark()
                aircrack_data = self._collect_aircrack()

                # Step 2: Preprocess and summarize
                processed_data = self.preprocessor.process_all(
                    kismet_data=kismet_data,
                    wireshark_data=wireshark_data,
                    aircrack_data=aircrack_data,
                )

                # Step 3: Run anomaly detection
                anomalies = self.anomaly_detector.detect_all(
                    kismet_data=kismet_data,
                    wireshark_data=wireshark_data,
                    aircrack_data=aircrack_data,
                )

                # Step 4: AI Agent analysis
                analysis = self.agent.analyze(processed_data)

                # Step 5: Generate alerts
                anomaly_alerts = self.alert_manager.process_anomalies(anomalies)
                finding_alerts = self.alert_manager.process_findings(
                    analysis.get("findings", [])
                )

                # Step 6: Response Engine — evaluate findings for auto-remediation
                response_actions = self.response_engine.evaluate_findings(
                    findings=analysis.get("findings", []),
                    anomalies=anomalies,
                )

                # Step 7: Push updates to dashboard
                if self._socketio:
                    push_update(self._socketio, "analysis_complete", {
                        "analysis": analysis,
                        "anomaly_count": len(anomalies),
                        "alert_count": len(anomaly_alerts) + len(finding_alerts),
                    })

                    for alert in anomaly_alerts + finding_alerts:
                        push_update(
                            self._socketio, "new_alert", alert.to_dict()
                        )

                elapsed = time.time() - start_time
                self.logger.info(
                    f"Cycle #{cycle} complete in {elapsed:.1f}s | "
                    f"Risk: {analysis.get('risk_level', 'UNKNOWN')} | "
                    f"Findings: {len(analysis.get('findings', []))} | "
                    f"Anomalies: {len(anomalies)} | "
                    f"New Alerts: {len(anomaly_alerts) + len(finding_alerts)} | "
                    f"Response Actions: {len(response_actions)}"
                )

                # Save cycle summary
                self._save_cycle_summary(cycle, analysis, anomalies)

                # Persist to SQLite
                self._persist_cycle(
                    cycle, analysis, anomalies,
                    anomaly_alerts + finding_alerts,
                    processed_data,
                )

            except Exception as e:
                self.logger.error(f"Monitoring cycle #{cycle} failed: {e}")
                import traceback
                self.logger.debug(traceback.format_exc())

            # Wait for next cycle
            remaining = self.monitoring_interval - (time.time() - start_time)
            if remaining > 0 and self._running:
                time.sleep(remaining)

    def _collect_kismet(self) -> Optional[Dict[str, Any]]:
        """Collect data from Kismet."""
        if not self.config.get("kismet", {}).get("enabled", True):
            return None

        # Try REST API first
        data = self.kismet_collector.safe_collect()
        if data:
            return data

        # Fall back to log file parsing
        data = self.kismet_fallback.safe_collect()
        return data

    def _collect_wireshark(self) -> Optional[Dict[str, Any]]:
        """Collect data from Wireshark/TShark."""
        if not self.config.get("wireshark", {}).get("enabled", True):
            return None
        return self.wireshark_collector.safe_collect()

    def _collect_aircrack(self) -> Optional[Dict[str, Any]]:
        """Collect data from Aircrack-ng."""
        if not self.config.get("aircrack", {}).get("enabled", True):
            return None
        return self.aircrack_collector.safe_collect()

    def _save_cycle_summary(
        self, cycle: int, analysis: Dict, anomalies: list
    ):
        """Save a cycle summary to the data directory."""
        try:
            summary_dir = os.path.join(self.workspace_dir, "data", "processed")
            os.makedirs(summary_dir, exist_ok=True)

            filename = f"cycle_{cycle:05d}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            filepath = os.path.join(summary_dir, filename)

            summary = {
                "cycle": cycle,
                "timestamp": datetime.now().isoformat(),
                "risk_level": analysis.get("risk_level", "UNKNOWN"),
                "findings_count": len(analysis.get("findings", [])),
                "anomaly_count": len(anomalies),
                "executive_summary": analysis.get("executive_summary", ""),
                "llm_used": analysis.get("llm_used", False),
                "analysis_duration": analysis.get("analysis_duration", 0),
            }

            with open(filepath, "w") as f:
                json.dump(summary, f, indent=2)

            # Cleanup old summaries (keep last 100)
            self._cleanup_summaries(summary_dir, keep=100)

        except Exception as e:
            self.logger.debug(f"Failed to save cycle summary: {e}")

    def _persist_cycle(
        self,
        cycle: int,
        analysis: Dict,
        anomalies: list,
        new_alerts: list,
        processed_data: Dict,
    ):
        """Persist cycle data to SQLite."""
        try:
            landscape = processed_data.get("network_landscape", {})
            networks = landscape.get("aircrack_networks", [])
            device_inv = processed_data.get("device_inventory", {})
            clients = device_inv.get("client_associations", [])

            # Build encryption counts
            enc_counts: Dict[str, int] = {}
            for net in networks:
                enc = (net.get("privacy") or net.get("encryption") or "Unknown").upper()
                if "WPA3" in enc:
                    key = "WPA3"
                elif "WPA2" in enc and "EAP" in (net.get("auth", "").upper()):
                    key = "WPA2-EAP"
                elif "WPA2" in enc:
                    key = "WPA2"
                elif "WPA" in enc:
                    key = "WPA"
                elif "WEP" in enc:
                    key = "WEP"
                elif enc in ("", "OPN", "OPEN"):
                    key = "Open"
                else:
                    key = enc
                enc_counts[key] = enc_counts.get(key, 0) + 1

            self.db.save_cycle(
                cycle_num=cycle,
                analysis=analysis,
                anomalies=anomalies,
                new_alerts=new_alerts,
                networks=networks,
                clients=clients,
                encryption_counts=enc_counts,
            )
        except Exception as e:
            self.logger.debug(f"Failed to persist cycle to DB: {e}")

    def _cleanup_summaries(self, directory: str, keep: int = 100):
        """Remove old summary files."""
        files = sorted(
            [
                os.path.join(directory, f)
                for f in os.listdir(directory)
                if f.startswith("cycle_") and f.endswith(".json")
            ],
            key=os.path.getmtime,
            reverse=True,
        )
        for old_file in files[keep:]:
            try:
                os.remove(old_file)
            except OSError:
                pass

    def _init_dashboard(self):
        """Initialize the dashboard app and socketio (non-blocking)."""
        dashboard_config = self.config.get("dashboard", {})

        self.logger.info("Initializing dashboard...")

        app, socketio = create_dashboard(
            config=dashboard_config,
            get_status_fn=self._get_system_status,
            get_analysis_fn=lambda: self.agent.get_last_analysis(),
            get_alerts_fn=lambda severity=None, limit=50: (
                self.alert_manager.get_active_alerts(severity=severity, limit=limit)
            ),
            get_alert_summary_fn=lambda: self.alert_manager.get_alert_summary(),
            acknowledge_alert_fn=lambda aid: self.alert_manager.acknowledge_alert(aid),
            get_agent_status_fn=lambda: self.agent.get_status(),
            get_collector_status_fn=self._get_collector_statuses,
            get_detector_stats_fn=lambda: self.anomaly_detector.get_statistics(),
            db=self.db,
            nl_query_engine=self.nl_query_engine,
            report_generator=self.report_generator,
            response_engine=self.response_engine,
        )

        self._app = app
        self._socketio = socketio

        # Subscribe alert manager to push alerts to dashboard
        self.alert_manager.subscribe(
            lambda alert_data: push_update(socketio, "new_alert", alert_data)
        )

        # Subscribe response engine to push actions to dashboard
        self.response_engine.subscribe(
            lambda event, data: push_update(socketio, event, data)
        )

    def _run_dashboard(self):
        """Start serving the dashboard (blocking call)."""
        dashboard_config = self.config.get("dashboard", {})
        host = dashboard_config.get("host", "0.0.0.0")
        port = dashboard_config.get("port", 5000)
        debug = dashboard_config.get("debug", False)

        self.logger.info(f"Starting dashboard at http://{host}:{port}")

        # Run Flask with SocketIO (blocks)
        self._socketio.run(
            self._app,
            host=host,
            port=port,
            debug=debug,
            use_reloader=False,
            allow_unsafe_werkzeug=True,
        )

    def _get_system_status(self) -> Dict[str, Any]:
        """Get overall system status."""
        return {
            "name": "WirelessGuard AI",
            "version": self.config.get("general", {}).get("version", "1.0.0"),
            "status": "running" if self._running else "stopped",
            "monitoring_interval": self.monitoring_interval,
            "uptime_cycles": self.agent.cycle_count,
            "agent": self.agent.get_status(),
            "alert_summary": self.alert_manager.get_alert_summary(),
            "detector": self.anomaly_detector.get_statistics(),
        }

    def _get_collector_statuses(self) -> Dict[str, Any]:
        """Get status of all collectors."""
        return {
            "kismet": self.kismet_collector.get_status(),
            "wireshark": self.wireshark_collector.get_status(),
            "aircrack": self.aircrack_collector.get_status(),
        }


# ============================================================
# CLI Entry Point
# ============================================================
def parse_args():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="WirelessGuard AI - AI Agent Wireless Network Monitoring",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python3 main.py                        # Start with defaults
  sudo python3 main.py --no-dashboard          # Start without web dashboard
  sudo python3 main.py --interval 60           # Set monitoring interval
  sudo python3 main.py --config custom.yaml    # Use custom config
  sudo python3 main.py --interface wlan1mon    # Specify wireless interface
        """,
    )

    parser.add_argument(
        "--config", "-c",
        default="config/config.yaml",
        help="Path to configuration file (default: config/config.yaml)",
    )
    parser.add_argument(
        "--interval", "-i",
        type=int,
        default=None,
        help="Monitoring interval in seconds (overrides config)",
    )
    parser.add_argument(
        "--interface",
        default=None,
        help="Wireless interface to use (overrides config)",
    )
    parser.add_argument(
        "--no-dashboard",
        action="store_true",
        help="Disable web dashboard",
    )
    parser.add_argument(
        "--port", "-p",
        type=int,
        default=None,
        help="Dashboard port (default: 5000)",
    )
    parser.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        default=None,
        help="Logging level",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run in demo mode with simulated data",
    )

    return parser.parse_args()


def main():
    """Main entry point."""
    args = parse_args()

    # Determine workspace directory
    workspace_dir = os.path.dirname(os.path.abspath(__file__))
    os.chdir(workspace_dir)

    # Load configuration
    config_path = os.path.join(workspace_dir, args.config)
    if not os.path.exists(config_path):
        print(f"Config file not found: {config_path}")
        print("Will use default settings.")
        os.makedirs(os.path.dirname(config_path), exist_ok=True)
        # Will use defaults

    try:
        config = load_config(config_path)
    except Exception as e:
        print(f"Failed to load config: {e}")
        config = {}

    # Apply CLI overrides
    if args.interval:
        config.setdefault("general", {})["monitoring_interval"] = args.interval

    if args.interface:
        for section in ["wireshark", "aircrack", "network"]:
            config.setdefault(section, {})["capture_interface"] = args.interface
            config.setdefault(section, {})["monitor_interface"] = args.interface

    if args.port:
        config.setdefault("dashboard", {})["port"] = args.port

    if args.no_dashboard:
        config.setdefault("dashboard", {})["enabled"] = False

    # Ensure workspace_dir is set
    config.setdefault("general", {})["workspace_dir"] = workspace_dir

    # Setup logging
    log_level = args.log_level or config.get("general", {}).get("log_level", "INFO")
    log_dir = os.path.join(workspace_dir, "logs")
    setup_logging(log_level, log_dir)

    # Import project modules now (after env is loaded)
    _lazy_import_modules()

    logger = logging.getLogger("wirelessguard.main")

    # Create and start application
    app = WirelessGuardApp(config)

    # Register signal handlers
    def signal_handler(signum, frame):
        logger.info(f"\nReceived signal {signum}. Shutting down...")
        app.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    # Start
    try:
        app.start(dashboard=not args.no_dashboard)
    except KeyboardInterrupt:
        app.stop()
    except Exception as e:
        logger.error(f"Fatal error: {e}")
        import traceback
        logger.debug(traceback.format_exc())
        app.stop()
        sys.exit(1)


if __name__ == "__main__":
    main()
