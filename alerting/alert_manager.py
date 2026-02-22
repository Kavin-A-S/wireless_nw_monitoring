"""
WirelessGuard AI - Alert Manager
Manages security alert generation, formatting, logging, and delivery.
"""

import json
import logging
import os
import threading
import time
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional


class Alert:
    """Represents a single security alert."""

    SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

    def __init__(
        self,
        alert_id: str,
        alert_type: str,
        severity: str,
        title: str,
        description: str,
        recommendation: str = "",
        evidence: Optional[Dict[str, Any]] = None,
        source: str = "",
    ):
        self.id = alert_id
        self.type = alert_type
        self.severity = severity.upper()
        self.title = title
        self.description = description
        self.recommendation = recommendation
        self.evidence = evidence or {}
        self.source = source
        self.timestamp = datetime.now()
        self.acknowledged = False
        self.acknowledged_at = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert alert to dictionary."""
        return {
            "id": self.id,
            "type": self.type,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "recommendation": self.recommendation,
            "evidence": self.evidence,
            "source": self.source,
            "timestamp": self.timestamp.isoformat(),
            "acknowledged": self.acknowledged,
            "acknowledged_at": (
                self.acknowledged_at.isoformat() if self.acknowledged_at else None
            ),
        }

    def format_console(self) -> str:
        """Format alert for console display."""
        severity_symbols = {
            "CRITICAL": "🚨",
            "HIGH": "⚠️ ",
            "MEDIUM": "⚡",
            "LOW": "ℹ️ ",
            "INFO": "📋",
        }
        symbol = severity_symbols.get(self.severity, "•")
        return (
            f"{symbol} [{self.severity}] {self.type}: {self.title}\n"
            f"   {self.description}\n"
            f"   → {self.recommendation}"
        )

    def format_log(self) -> str:
        """Format alert for log file."""
        return (
            f"[{self.timestamp.isoformat()}] [{self.severity}] "
            f"[{self.type}] {self.title} | {self.description} | "
            f"Action: {self.recommendation}"
        )


class AlertManager:
    """
    Manages the lifecycle of security alerts.

    Responsibilities:
    - Generate alerts from anomalies and findings
    - Format alerts for different outputs (console, file, dashboard)
    - Track alert history
    - Prevent alert storms via cooldown
    - Provide alert summaries for the dashboard
    """

    def __init__(self, config: Dict[str, Any]):
        self.logger = logging.getLogger("wirelessguard.alerting")
        self.config = config.get("alerting", {})

        self.console_alerts = self.config.get("console_alerts", True)
        self.file_alerts = self.config.get("file_alerts", True)
        self.alert_log_path = self.config.get(
            "alert_log", "logs/alerts.log"
        )
        self.cooldown_seconds = self.config.get("alert_cooldown", 300)

        # Alert tracking
        self._lock = threading.Lock()
        self._alerts: List[Alert] = []
        self._alert_counter = 0
        self._cooldown_tracker: Dict[str, float] = {}
        self._subscribers: List[Callable] = []

        # Create log directory
        log_dir = os.path.dirname(self.alert_log_path)
        if log_dir:
            os.makedirs(log_dir, exist_ok=True)

    def process_anomalies(
        self, anomalies: List[Dict[str, Any]]
    ) -> List[Alert]:
        """
        Convert detected anomalies into alerts.
        Applies cooldown and generates formatted alerts.
        """
        new_alerts = []

        for anomaly in anomalies:
            # Check cooldown
            cooldown_key = (
                f"{anomaly['type']}_"
                f"{anomaly.get('evidence', {}).get('bssid', 'global')}"
            )
            if not self._check_cooldown(cooldown_key):
                continue

            # Create alert
            self._alert_counter += 1
            alert = Alert(
                alert_id=f"WG-{self._alert_counter:05d}",
                alert_type=anomaly["type"],
                severity=anomaly["severity"],
                title=anomaly["type"].replace("_", " ").title(),
                description=anomaly["description"],
                recommendation=anomaly.get("recommendation", ""),
                evidence=anomaly.get("evidence", {}),
                source=anomaly.get("source", "anomaly_detector"),
            )

            self._alerts.append(alert)
            new_alerts.append(alert)

            # Dispatch alert
            self._dispatch_alert(alert)

        return new_alerts

    def process_findings(
        self, findings: List[Dict[str, Any]]
    ) -> List[Alert]:
        """
        Convert AI agent findings into alerts.
        Only creates alerts for significant findings.
        """
        new_alerts = []

        for finding in findings:
            severity = finding.get("severity", "INFO")
            # Only alert for MEDIUM and above
            if severity not in ["CRITICAL", "HIGH", "MEDIUM"]:
                continue

            cooldown_key = f"finding_{finding.get('type', 'unknown')}"
            if not self._check_cooldown(cooldown_key):
                continue

            self._alert_counter += 1
            alert = Alert(
                alert_id=f"WG-{self._alert_counter:05d}",
                alert_type=finding.get("type", "UNKNOWN"),
                severity=severity,
                title=finding.get("type", "Security Finding").replace("_", " ").title(),
                description=finding.get("description", ""),
                recommendation=finding.get("recommendation", ""),
                evidence=finding.get("evidence", {}),
                source=finding.get("source", "ai_agent"),
            )

            self._alerts.append(alert)
            new_alerts.append(alert)
            self._dispatch_alert(alert)

        return new_alerts

    def _check_cooldown(self, key: str) -> bool:
        """Check if a cooldown period has elapsed for an alert type."""
        now = time.time()
        last_time = self._cooldown_tracker.get(key, 0)

        if now - last_time >= self.cooldown_seconds:
            self._cooldown_tracker[key] = now
            return True
        return False

    def _dispatch_alert(self, alert: Alert):
        """Dispatch alert to all configured outputs."""
        # Console output
        if self.console_alerts:
            self._console_alert(alert)

        # File logging
        if self.file_alerts:
            self._file_alert(alert)

        # Notify subscribers (e.g., dashboard)
        for subscriber in self._subscribers:
            try:
                subscriber(alert.to_dict())
            except Exception as e:
                self.logger.error(f"Alert subscriber error: {e}")

    def _console_alert(self, alert: Alert):
        """Output alert to console with Rich formatting."""
        try:
            from rich.console import Console
            from rich.panel import Panel

            console = Console()
            colors = {
                "CRITICAL": "bold red",
                "HIGH": "red",
                "MEDIUM": "yellow",
                "LOW": "blue",
                "INFO": "green",
            }
            color = colors.get(alert.severity, "white")

            panel = Panel(
                f"[{color}]{alert.description}[/{color}]\n\n"
                f"[dim]Recommendation:[/dim] {alert.recommendation}",
                title=f"[{color}][{alert.severity}] {alert.type}[/{color}]",
                subtitle=f"[dim]{alert.id} | {alert.timestamp.strftime('%H:%M:%S')}[/dim]",
                border_style=color,
            )
            console.print(panel)

        except ImportError:
            # Fallback without Rich
            print(alert.format_console())

    def _file_alert(self, alert: Alert):
        """Log alert to file."""
        try:
            with open(self.alert_log_path, "a") as f:
                f.write(alert.format_log() + "\n")
        except Exception as e:
            self.logger.error(f"Failed to write alert to file: {e}")

    def subscribe(self, callback: Callable):
        """Subscribe to alert notifications."""
        self._subscribers.append(callback)

    def acknowledge_alert(self, alert_id: str) -> bool:
        """Acknowledge an alert."""
        for alert in self._alerts:
            if alert.id == alert_id:
                alert.acknowledged = True
                alert.acknowledged_at = datetime.now()
                return True
        return False

    def get_active_alerts(
        self, severity: Optional[str] = None, limit: int = 50
    ) -> List[Dict[str, Any]]:
        """Get active (unacknowledged) alerts."""
        with self._lock:
            alerts = [
                a.to_dict() for a in self._alerts if not a.acknowledged
            ]

        if severity:
            alerts = [a for a in alerts if a["severity"] == severity.upper()]

        # Sort by severity then timestamp
        severity_order = Alert.SEVERITY_ORDER
        alerts.sort(
            key=lambda a: (
                severity_order.get(a["severity"], 5),
                a["timestamp"],
            )
        )

        return alerts[:limit]

    def get_all_alerts(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get all recent alerts."""
        with self._lock:
            return [a.to_dict() for a in self._alerts[-limit:]]

    def get_alert_summary(self) -> Dict[str, Any]:
        """Get a summary of alert activity."""
        with self._lock:
            active = [a for a in self._alerts if not a.acknowledged]
            acknowledged = [a for a in self._alerts if a.acknowledged]

            severity_counts = {}
            for a in active:
                severity_counts[a.severity] = severity_counts.get(a.severity, 0) + 1

            return {
                "total_alerts": len(self._alerts),
                "active_alerts": len(active),
                "acknowledged_alerts": len(acknowledged),
                "severity_breakdown": severity_counts,
                "latest_alert": (
                    self._alerts[-1].to_dict() if self._alerts else None
                ),
                "alert_rate": self._calculate_alert_rate(),
            }

    def _calculate_alert_rate(self) -> float:
        """Calculate alerts per hour."""
        if len(self._alerts) < 2:
            return 0.0

        first = self._alerts[0].timestamp
        last = self._alerts[-1].timestamp
        duration_hours = (last - first).total_seconds() / 3600

        if duration_hours > 0:
            return round(len(self._alerts) / duration_hours, 1)
        return 0.0

    def clear_old_alerts(self, max_age_hours: int = 24):
        """Remove alerts older than max_age_hours."""
        cutoff = datetime.now()
        original_count = len(self._alerts)
        self._alerts = [
            a
            for a in self._alerts
            if (cutoff - a.timestamp).total_seconds() < max_age_hours * 3600
        ]
        removed = original_count - len(self._alerts)
        if removed:
            self.logger.info(f"Cleared {removed} old alerts")
