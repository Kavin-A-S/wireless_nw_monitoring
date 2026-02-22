"""
WirelessGuard AI - Autonomous Response Engine
Detects threats and executes remediation actions.

Safety model:
  Level 1 — Observe & Log: always active. Every finding is logged.
  Level 2 — Auto-Resolve (non-critical): deauth rogue APs, block MACs,
             rate-limit, channel-switch — executed automatically.
  Level 3 — Approval-Required (CRITICAL): same actions but dashboard
             approval button required before execution.

NO Telegram. All notifications go through the dashboard's SocketIO
push and the response_actions table in SQLite.
"""

import json
import logging
import os
import subprocess
import threading
import time
from datetime import datetime
from enum import Enum
from typing import Any, Callable, Dict, List, Optional

logger = logging.getLogger("wirelessguard.response")


# ------------------------------------------------------------------ #
# Enums
# ------------------------------------------------------------------ #
class ActionStatus(str, Enum):
    PENDING = "pending"          # waiting for approval (critical)
    APPROVED = "approved"        # user approved
    EXECUTING = "executing"      # executing right now
    COMPLETED = "completed"      # done successfully
    FAILED = "failed"            # execution failed
    DENIED = "denied"            # user denied
    AUTO = "auto"                # auto-executed (non-critical)


class ActionType(str, Enum):
    DEAUTH_ROGUE = "deauth_rogue_ap"
    BLOCK_MAC = "block_mac"
    RATE_LIMIT = "rate_limit"
    CHANNEL_SWITCH = "channel_switch"
    LOG_ONLY = "log_only"
    ALERT_ESCALATE = "alert_escalate"


# ------------------------------------------------------------------ #
# Threat → Response mapping
# ------------------------------------------------------------------ #
# For each finding type + severity, define what action to take.
RESPONSE_RULES: List[Dict[str, Any]] = [
    # CRITICAL findings → approval required
    {
        "match_types": [
            "ROGUE_AP", "EVIL_TWIN", "EVIL_TWIN_DETECTED",
            "ROGUE_ACCESS_POINT", "UNAUTHORIZED_AP",
        ],
        "min_severity": "CRITICAL",
        "action": ActionType.DEAUTH_ROGUE,
        "requires_approval": True,
        "description": "Send deauth frames to disconnect clients from rogue AP",
    },
    {
        "match_types": [
            "ACTIVE_ATTACK", "MAN_IN_THE_MIDDLE", "ARP_SPOOFING",
            "ARP_POISONING", "DNS_SPOOFING",
        ],
        "min_severity": "CRITICAL",
        "action": ActionType.BLOCK_MAC,
        "requires_approval": True,
        "description": "Block attacker MAC via iptables firewall rule",
    },
    # HIGH findings → auto-resolve
    {
        "match_types": [
            "ROGUE_AP", "EVIL_TWIN", "EVIL_TWIN_DETECTED",
            "ROGUE_ACCESS_POINT", "UNAUTHORIZED_AP",
        ],
        "min_severity": "HIGH",
        "action": ActionType.DEAUTH_ROGUE,
        "requires_approval": False,
        "description": "Auto-deauth rogue AP (HIGH severity — automatic)",
    },
    {
        "match_types": [
            "DEAUTH_FLOOD", "DEAUTH_ATTACK", "DEAUTHENTICATION_FLOOD",
            "BEACON_FLOOD", "BEACON_FLOOD_DETECTED",
        ],
        "min_severity": "HIGH",
        "action": ActionType.CHANNEL_SWITCH,
        "requires_approval": False,
        "description": "Auto-switch monitored channel to avoid flood",
    },
    {
        "match_types": [
            "EXCESSIVE_TRAFFIC", "TRAFFIC_ANOMALY", "UNUSUAL_TRAFFIC",
            "BANDWIDTH_ABUSE",
        ],
        "min_severity": "HIGH",
        "action": ActionType.RATE_LIMIT,
        "requires_approval": False,
        "description": "Apply rate-limiting to suspicious source",
    },
    {
        "match_types": [
            "ACTIVE_ATTACK", "MAN_IN_THE_MIDDLE", "ARP_SPOOFING",
            "ARP_POISONING", "DNS_SPOOFING",
        ],
        "min_severity": "HIGH",
        "action": ActionType.BLOCK_MAC,
        "requires_approval": False,
        "description": "Auto-block attacker MAC via iptables",
    },
    # MEDIUM findings → log + escalate
    {
        "match_types": [
            "WEAK_ENCRYPTION", "WEP_DETECTED", "OPEN_NETWORK",
            "WEP_ENCRYPTION", "WEAK_ENCRYPTION_DETECTED",
        ],
        "min_severity": "MEDIUM",
        "action": ActionType.ALERT_ESCALATE,
        "requires_approval": False,
        "description": "Escalate weak-encryption alert for admin review",
    },
    {
        "match_types": [
            "NEW_DEVICE", "UNKNOWN_DEVICE", "NEW_DEVICE_DETECTED",
        ],
        "min_severity": "MEDIUM",
        "action": ActionType.LOG_ONLY,
        "requires_approval": False,
        "description": "Log new device detection for review",
    },
]

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


class ResponseAction:
    """Represents a single response action."""

    _counter = 0
    _counter_lock = threading.Lock()

    def __init__(
        self,
        action_type: ActionType,
        target: str,
        description: str,
        requires_approval: bool,
        severity: str,
        finding: Dict[str, Any],
    ):
        with self._counter_lock:
            ResponseAction._counter += 1
            self.id = f"RA-{ResponseAction._counter:05d}"

        self.action_type = action_type
        self.target = target  # MAC, channel, or IP
        self.description = description
        self.requires_approval = requires_approval
        self.severity = severity
        self.finding = finding

        self.status = ActionStatus.PENDING if requires_approval else ActionStatus.AUTO
        self.created_at = datetime.now()
        self.executed_at: Optional[datetime] = None
        self.result: str = ""
        self.execution_log: List[str] = []

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "action_type": self.action_type.value,
            "target": self.target,
            "description": self.description,
            "requires_approval": self.requires_approval,
            "severity": self.severity,
            "status": self.status.value,
            "created_at": self.created_at.isoformat(),
            "executed_at": self.executed_at.isoformat() if self.executed_at else None,
            "result": self.result,
            "execution_log": self.execution_log,
            "finding_type": self.finding.get("type", ""),
            "finding_title": self.finding.get("title", self.finding.get("type", "")),
            "finding_bssid": self.finding.get("bssid", ""),
            "finding_ssid": self.finding.get("ssid", ""),
        }


class ResponseEngine:
    """
    Autonomous response engine.
    Evaluates findings, creates actions, auto-executes non-critical ones,
    and queues critical ones for dashboard approval.
    """

    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.enabled = config.get("response_engine", {}).get("enabled", True)
        self.interface = config.get("network", {}).get("monitor_interface", "wlan0mon")
        self.managed_iface = config.get("network", {}).get("managed_interface", "wlan0")

        self._lock = threading.Lock()
        self._actions: List[ResponseAction] = []
        self._action_map: Dict[str, ResponseAction] = {}
        self._cooldown: Dict[str, float] = {}
        self._cooldown_secs = config.get("response_engine", {}).get("cooldown", 600)
        self._subscribers: List[Callable] = []
        self._db = None

        # Track blocked MACs and applied rules for cleanup
        self._blocked_macs: set = set()
        self._rate_limited: set = set()

        logger.info("Response engine initialized (enabled=%s)", self.enabled)

    def set_db(self, db):
        """Attach database for persistence."""
        self._db = db

    def subscribe(self, callback: Callable):
        """Subscribe to action events (for dashboard push)."""
        self._subscribers.append(callback)

    def _notify(self, event: str, data: Dict[str, Any]):
        """Push event to subscribers."""
        for cb in self._subscribers:
            try:
                cb(event, data)
            except Exception as e:
                logger.error(f"Response subscriber error: {e}")

    # ------------------------------------------------------------------ #
    # Main entry: evaluate findings from a cycle
    # ------------------------------------------------------------------ #
    def evaluate_findings(
        self,
        findings: List[Dict[str, Any]],
        anomalies: List[Dict[str, Any]],
    ) -> List[ResponseAction]:
        """
        Evaluate findings + anomalies against response rules.
        Creates actions, auto-executes non-critical, queues critical.
        Returns list of new actions.
        """
        if not self.enabled:
            return []

        new_actions: List[ResponseAction] = []

        # Combine findings and anomalies
        all_items = list(findings) + list(anomalies)

        for item in all_items:
            item_type = (item.get("type", "") or "").upper().replace(" ", "_")
            item_severity = (item.get("severity", "INFO") or "INFO").upper()

            # Find matching rule
            for rule in RESPONSE_RULES:
                match_types = [t.upper() for t in rule["match_types"]]
                min_sev = rule["min_severity"]

                # Check type match
                type_match = any(mt in item_type for mt in match_types)
                if not type_match:
                    # Also try partial match 
                    type_match = any(item_type in mt for mt in match_types)

                if not type_match:
                    continue

                # Check severity
                if SEVERITY_ORDER.get(item_severity, 4) > SEVERITY_ORDER.get(min_sev, 4):
                    continue

                # Cooldown check
                target = item.get("bssid", "") or item.get("evidence", {}).get("bssid", "") or item_type
                cooldown_key = f"{rule['action']}_{target}"
                now = time.time()
                if now - self._cooldown.get(cooldown_key, 0) < self._cooldown_secs:
                    continue
                self._cooldown[cooldown_key] = now

                # Determine if this specific action needs approval
                # CRITICAL severity always needs approval, regardless of rule
                needs_approval = rule["requires_approval"] or item_severity == "CRITICAL"

                action = ResponseAction(
                    action_type=rule["action"],
                    target=target,
                    description=rule["description"],
                    requires_approval=needs_approval,
                    severity=item_severity,
                    finding=item,
                )

                with self._lock:
                    self._actions.append(action)
                    self._action_map[action.id] = action

                new_actions.append(action)

                # Auto-execute if non-critical
                if not needs_approval:
                    self._execute_action(action)
                else:
                    logger.warning(
                        f"⚠ ACTION PENDING APPROVAL: {action.id} | "
                        f"{action.action_type.value} on {action.target} | "
                        f"Severity: {action.severity}"
                    )
                    self._notify("action_pending", action.to_dict())

                # Persist to DB
                if self._db:
                    try:
                        self._db.save_action(action.to_dict())
                    except Exception as e:
                        logger.debug(f"Failed to persist action: {e}")

                break  # Only one action per finding

        if new_actions:
            logger.info(
                f"Response engine evaluated {len(all_items)} items → "
                f"{len(new_actions)} actions "
                f"({sum(1 for a in new_actions if a.requires_approval)} pending approval)"
            )

        return new_actions

    # ------------------------------------------------------------------ #
    # Approval / Denial
    # ------------------------------------------------------------------ #
    def approve_action(self, action_id: str) -> Optional[Dict[str, Any]]:
        """Approve a pending action → execute it."""
        action = self._action_map.get(action_id)
        if not action or action.status != ActionStatus.PENDING:
            return None

        action.status = ActionStatus.APPROVED
        self._execute_action(action)
        self._notify("action_executed", action.to_dict())

        if self._db:
            try:
                self._db.update_action(action.id, action.status.value, action.result)
            except Exception:
                pass

        return action.to_dict()

    def deny_action(self, action_id: str) -> Optional[Dict[str, Any]]:
        """Deny a pending action."""
        action = self._action_map.get(action_id)
        if not action or action.status != ActionStatus.PENDING:
            return None

        action.status = ActionStatus.DENIED
        action.result = "Denied by operator"
        action.executed_at = datetime.now()
        self._notify("action_denied", action.to_dict())

        if self._db:
            try:
                self._db.update_action(action.id, action.status.value, action.result)
            except Exception:
                pass

        return action.to_dict()

    # ------------------------------------------------------------------ #
    # Execution dispatch
    # ------------------------------------------------------------------ #
    def _execute_action(self, action: ResponseAction):
        """Execute an action (runs in a thread to avoid blocking)."""
        def _run():
            action.status = ActionStatus.EXECUTING
            try:
                handler = {
                    ActionType.DEAUTH_ROGUE: self._exec_deauth,
                    ActionType.BLOCK_MAC: self._exec_block_mac,
                    ActionType.RATE_LIMIT: self._exec_rate_limit,
                    ActionType.CHANNEL_SWITCH: self._exec_channel_switch,
                    ActionType.LOG_ONLY: self._exec_log_only,
                    ActionType.ALERT_ESCALATE: self._exec_escalate,
                }.get(action.action_type, self._exec_log_only)

                result = handler(action)
                action.status = ActionStatus.COMPLETED
                action.result = result
                action.executed_at = datetime.now()
                logger.info(
                    f"✓ Action {action.id} completed: {action.action_type.value} → {result}"
                )

            except Exception as e:
                action.status = ActionStatus.FAILED
                action.result = f"Error: {str(e)}"
                action.executed_at = datetime.now()
                logger.error(f"✗ Action {action.id} failed: {e}")

            self._notify("action_completed", action.to_dict())

            if self._db:
                try:
                    self._db.update_action(action.id, action.status.value, action.result)
                except Exception:
                    pass

        t = threading.Thread(target=_run, daemon=True, name=f"Action-{action.id}")
        t.start()

    # ------------------------------------------------------------------ #
    # Action executors
    # ------------------------------------------------------------------ #
    def _exec_deauth(self, action: ResponseAction) -> str:
        """Send deauth frames to a rogue AP using aireplay-ng."""
        target_mac = action.target
        if not target_mac or len(target_mac) < 12:
            action.execution_log.append("No valid MAC target for deauth")
            return "Skipped — no valid MAC address"

        cmd = [
            "aireplay-ng", "--deauth", "10",
            "-a", target_mac,
            self.interface,
        ]
        action.execution_log.append(f"Running: {' '.join(cmd)}")

        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=30
            )
            output = result.stdout + result.stderr
            action.execution_log.append(f"Exit code: {result.returncode}")
            action.execution_log.append(f"Output: {output[:500]}")

            if result.returncode == 0:
                return f"Deauth sent to {target_mac} (10 frames)"
            else:
                return f"Deauth attempted on {target_mac} — exit code {result.returncode}"
        except subprocess.TimeoutExpired:
            return f"Deauth on {target_mac} — timed out (30s)"
        except FileNotFoundError:
            return "aireplay-ng not found — install aircrack-ng suite"

    def _exec_block_mac(self, action: ResponseAction) -> str:
        """Block a MAC address using iptables."""
        target_mac = action.target
        if not target_mac or len(target_mac) < 12:
            return "Skipped — no valid MAC address"

        if target_mac in self._blocked_macs:
            return f"MAC {target_mac} already blocked"

        cmd = [
            "iptables", "-A", "INPUT",
            "-m", "mac", "--mac-source", target_mac,
            "-j", "DROP",
        ]
        action.execution_log.append(f"Running: {' '.join(cmd)}")

        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0:
                self._blocked_macs.add(target_mac)
                return f"Blocked MAC {target_mac} via iptables"
            else:
                return f"iptables failed: {result.stderr[:200]}"
        except FileNotFoundError:
            return "iptables not available"

    def _exec_rate_limit(self, action: ResponseAction) -> str:
        """Apply rate limiting using tc (traffic control)."""
        target_mac = action.target
        if target_mac in self._rate_limited:
            return f"Rate limit already applied for {target_mac}"

        # Use tc to rate-limit 
        iface = self.managed_iface
        cmd_check = ["tc", "qdisc", "show", "dev", iface]
        action.execution_log.append(f"Checking tc on {iface}")

        try:
            # Add a simple tbf qdisc to limit bandwidth
            cmds = [
                ["tc", "qdisc", "add", "dev", iface, "root", "tbf",
                 "rate", "1mbit", "burst", "32kbit", "latency", "400ms"],
            ]

            for cmd in cmds:
                result = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=10
                )
                action.execution_log.append(
                    f"CMD: {' '.join(cmd)} → rc={result.returncode}"
                )

            self._rate_limited.add(target_mac)
            return f"Rate-limited traffic on {iface} (1 Mbit/s cap)"

        except FileNotFoundError:
            return "tc (traffic control) not available"

    def _exec_channel_switch(self, action: ResponseAction) -> str:
        """Switch the monitor interface to a different channel."""
        # Find the current channel from the finding
        current_ch = action.finding.get("channel", "")
        if not current_ch:
            current_ch = action.finding.get("evidence", {}).get("channel", "6")

        try:
            current_ch_num = int(str(current_ch).strip())
        except (ValueError, TypeError):
            current_ch_num = 6

        # Pick a different channel (rotate through 1, 6, 11)
        safe_channels = [1, 6, 11]
        new_ch = next(
            (c for c in safe_channels if c != current_ch_num),
            1,
        )

        cmd = ["iwconfig", self.interface, "channel", str(new_ch)]
        action.execution_log.append(f"Switching from ch{current_ch_num} to ch{new_ch}")

        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0:
                return f"Channel switched from {current_ch_num} to {new_ch}"
            else:
                return f"Channel switch failed: {result.stderr[:200]}"
        except FileNotFoundError:
            return "iwconfig not available"

    def _exec_log_only(self, action: ResponseAction) -> str:
        """Just log the finding (Level 1 observe)."""
        finding_type = action.finding.get("type", "unknown")
        return f"Logged: {finding_type} on {action.target}"

    def _exec_escalate(self, action: ResponseAction) -> str:
        """Escalate alert — push notification to dashboard."""
        self._notify("alert_escalated", action.to_dict())
        return f"Escalated: {action.finding.get('type', 'unknown')} — admin notified via dashboard"

    # ------------------------------------------------------------------ #
    # Queries
    # ------------------------------------------------------------------ #
    def get_pending_actions(self) -> List[Dict[str, Any]]:
        """Get actions waiting for approval."""
        with self._lock:
            return [
                a.to_dict() for a in self._actions
                if a.status == ActionStatus.PENDING
            ]

    def get_all_actions(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get all recent actions."""
        with self._lock:
            return [a.to_dict() for a in self._actions[-limit:]]

    def get_action_summary(self) -> Dict[str, Any]:
        """Get action summary."""
        with self._lock:
            total = len(self._actions)
            pending = sum(1 for a in self._actions if a.status == ActionStatus.PENDING)
            auto = sum(1 for a in self._actions if a.status == ActionStatus.AUTO or a.status == ActionStatus.COMPLETED)
            failed = sum(1 for a in self._actions if a.status == ActionStatus.FAILED)
            denied = sum(1 for a in self._actions if a.status == ActionStatus.DENIED)

            by_type: Dict[str, int] = {}
            for a in self._actions:
                by_type[a.action_type.value] = by_type.get(a.action_type.value, 0) + 1

            return {
                "total_actions": total,
                "pending_approval": pending,
                "auto_resolved": auto,
                "failed": failed,
                "denied": denied,
                "blocked_macs": list(self._blocked_macs),
                "rate_limited": list(self._rate_limited),
                "by_type": by_type,
            }

    def cleanup(self):
        """Remove iptables rules and tc qdiscs added by this engine."""
        for mac in list(self._blocked_macs):
            try:
                subprocess.run(
                    ["iptables", "-D", "INPUT", "-m", "mac",
                     "--mac-source", mac, "-j", "DROP"],
                    capture_output=True, timeout=5,
                )
                self._blocked_macs.discard(mac)
                logger.info(f"Removed iptables block for {mac}")
            except Exception:
                pass

        if self._rate_limited:
            try:
                subprocess.run(
                    ["tc", "qdisc", "del", "dev", self.managed_iface, "root"],
                    capture_output=True, timeout=5,
                )
                self._rate_limited.clear()
                logger.info("Removed tc rate limiting")
            except Exception:
                pass
