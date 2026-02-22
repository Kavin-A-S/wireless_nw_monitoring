"""
WirelessGuard AI - Agent Memory System
Maintains short-term and long-term context for the AI agent.
"""

import json
import logging
import os
import time
from collections import deque
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional


class AgentMemory:
    """
    Memory system for the WirelessGuard AI agent.

    Maintains:
    - Short-term memory: recent events and observations (sliding window)
    - Long-term memory: persistent patterns and known threats
    - Network baseline: learned normal behavior
    - Alert history: previously generated alerts to avoid duplicates
    """

    def __init__(self, config: Dict[str, Any], data_dir: str):
        self.logger = logging.getLogger("wirelessguard.agent.memory")
        self.max_short_term = config.get("memory_size", 50)
        self.data_dir = data_dir
        self.memory_file = os.path.join(data_dir, "agent_memory.json")

        # Short-term memory (recent events)
        self.short_term: deque = deque(maxlen=self.max_short_term)

        # Long-term memory (persistent knowledge)
        self.long_term: Dict[str, Any] = {
            "known_devices": {},       # MAC -> device info
            "known_networks": {},      # SSID -> network info
            "network_baseline": {},    # Normal behavior patterns
            "threat_history": [],      # Past detected threats
            "agent_observations": [],  # Agent's own observations
        }

        # Alert history (for cooldown tracking)
        self.alert_history: Dict[str, float] = {}

        # Network baseline tracking
        self.baseline: Dict[str, Any] = {
            "avg_device_count": 0,
            "avg_ap_count": 0,
            "avg_traffic_rate": 0,
            "normal_channels": set(),
            "normal_encryption_types": set(),
            "observation_count": 0,
        }

        # Load persisted memory
        self._load_memory()

    def add_event(self, event: Dict[str, Any]):
        """Add an event to short-term memory."""
        event["memory_timestamp"] = datetime.now().isoformat()
        self.short_term.append(event)
        self.logger.debug(f"Event added to short-term memory (size: {len(self.short_term)})")

    def add_observation(self, observation: str, category: str = "general"):
        """Add an agent observation to long-term memory."""
        obs = {
            "timestamp": datetime.now().isoformat(),
            "category": category,
            "observation": observation,
        }
        self.long_term["agent_observations"].append(obs)
        # Keep only last 100 observations
        self.long_term["agent_observations"] = self.long_term["agent_observations"][-100:]
        self._save_memory()

    def update_device(self, mac: str, info: Dict[str, Any]):
        """Update known device information."""
        if mac not in self.long_term["known_devices"]:
            info["first_seen"] = datetime.now().isoformat()
            info["is_new"] = True
        else:
            existing = self.long_term["known_devices"][mac]
            info["first_seen"] = existing.get("first_seen", datetime.now().isoformat())
            info["is_new"] = False

        info["last_seen"] = datetime.now().isoformat()
        self.long_term["known_devices"][mac] = info

    def update_network(self, ssid: str, info: Dict[str, Any]):
        """Update known network information."""
        if ssid not in self.long_term["known_networks"]:
            info["first_seen"] = datetime.now().isoformat()
            info["is_new"] = True
        else:
            existing = self.long_term["known_networks"][ssid]
            info["first_seen"] = existing.get("first_seen", datetime.now().isoformat())
            info["is_new"] = False
            # Check for changes
            if existing.get("encryption") != info.get("encryption"):
                info["encryption_changed"] = True
                info["previous_encryption"] = existing.get("encryption")

        info["last_seen"] = datetime.now().isoformat()
        self.long_term["known_networks"][ssid] = info

    def add_threat(self, threat: Dict[str, Any]):
        """Record a detected threat."""
        threat["timestamp"] = datetime.now().isoformat()
        self.long_term["threat_history"].append(threat)
        # Keep only last 200 threats
        self.long_term["threat_history"] = self.long_term["threat_history"][-200:]
        self._save_memory()

    def update_baseline(
        self, device_count: int, ap_count: int, traffic_rate: float
    ):
        """Update the network baseline with new observations."""
        n = self.baseline["observation_count"]
        if n == 0:
            self.baseline["avg_device_count"] = device_count
            self.baseline["avg_ap_count"] = ap_count
            self.baseline["avg_traffic_rate"] = traffic_rate
        else:
            # Exponential moving average
            alpha = 0.1
            self.baseline["avg_device_count"] = (
                alpha * device_count + (1 - alpha) * self.baseline["avg_device_count"]
            )
            self.baseline["avg_ap_count"] = (
                alpha * ap_count + (1 - alpha) * self.baseline["avg_ap_count"]
            )
            self.baseline["avg_traffic_rate"] = (
                alpha * traffic_rate
                + (1 - alpha) * self.baseline["avg_traffic_rate"]
            )

        self.baseline["observation_count"] = n + 1

    def should_alert(self, alert_key: str, cooldown: int = 300) -> bool:
        """Check if an alert should be generated (respecting cooldown)."""
        now = time.time()
        last_alert = self.alert_history.get(alert_key, 0)
        if now - last_alert > cooldown:
            self.alert_history[alert_key] = now
            return True
        return False

    def get_context_summary(self) -> str:
        """
        Generate a context summary for the AI agent.
        This provides the agent with historical context for reasoning.
        """
        parts = []

        # Recent history
        if self.short_term:
            parts.append(f"Recent events in memory: {len(self.short_term)}")
            # Summarize last few events
            recent = list(self.short_term)[-5:]
            for evt in recent:
                risk = evt.get("security_indicators", {}).get("risk_level", "?")
                sources = evt.get("sources_active", [])
                parts.append(
                    f"  [{evt.get('timestamp', '?')}] "
                    f"Risk: {risk}, Sources: {', '.join(sources)}"
                )

        # Known devices summary
        devices = self.long_term.get("known_devices", {})
        if devices:
            new_count = sum(1 for d in devices.values() if d.get("is_new"))
            parts.append(
                f"\nKnown devices: {len(devices)} "
                f"(new this session: {new_count})"
            )

        # Known networks summary
        networks = self.long_term.get("known_networks", {})
        if networks:
            parts.append(f"Known networks: {len(networks)}")
            changed = [
                n for n in networks.values() if n.get("encryption_changed")
            ]
            if changed:
                parts.append(f"  ⚠ Networks with encryption changes: {len(changed)}")

        # Baseline
        if self.baseline["observation_count"] > 0:
            parts.append(
                f"\nBaseline (from {self.baseline['observation_count']} observations):"
            )
            parts.append(
                f"  Avg devices: {self.baseline['avg_device_count']:.0f}"
            )
            parts.append(f"  Avg APs: {self.baseline['avg_ap_count']:.0f}")
            parts.append(
                f"  Avg traffic: {self.baseline['avg_traffic_rate']:.1f} pkt/s"
            )

        # Recent threats
        threats = self.long_term.get("threat_history", [])
        if threats:
            recent_threats = threats[-5:]
            parts.append(f"\nRecent threats ({len(threats)} total):")
            for t in recent_threats:
                parts.append(f"  [{t.get('timestamp', '?')}] {t.get('type', '?')}")

        return "\n".join(parts) if parts else "No historical context available."

    def get_new_devices(self) -> List[Dict[str, Any]]:
        """Get list of newly discovered devices."""
        return [
            {"mac": mac, **info}
            for mac, info in self.long_term.get("known_devices", {}).items()
            if info.get("is_new")
        ]

    def get_network_changes(self) -> List[Dict[str, Any]]:
        """Get list of networks that have changed."""
        return [
            {"ssid": ssid, **info}
            for ssid, info in self.long_term.get("known_networks", {}).items()
            if info.get("encryption_changed")
        ]

    def _save_memory(self):
        """Persist long-term memory to disk."""
        try:
            save_data = {
                "long_term": self.long_term,
                "baseline": {
                    k: list(v) if isinstance(v, set) else v
                    for k, v in self.baseline.items()
                },
                "alert_history": self.alert_history,
                "saved_at": datetime.now().isoformat(),
            }
            os.makedirs(os.path.dirname(self.memory_file), exist_ok=True)
            with open(self.memory_file, "w") as f:
                json.dump(save_data, f, indent=2, default=str)
        except Exception as e:
            self.logger.error(f"Failed to save memory: {e}")

    def _load_memory(self):
        """Load persisted memory from disk."""
        if not os.path.exists(self.memory_file):
            return

        try:
            with open(self.memory_file, "r") as f:
                save_data = json.load(f)

            self.long_term = save_data.get("long_term", self.long_term)
            baseline_data = save_data.get("baseline", {})
            for key in ["normal_channels", "normal_encryption_types"]:
                if key in baseline_data and isinstance(baseline_data[key], list):
                    baseline_data[key] = set(baseline_data[key])
            self.baseline.update(baseline_data)
            self.alert_history = save_data.get("alert_history", {})

            self.logger.info("Memory loaded from disk")
        except Exception as e:
            self.logger.warning(f"Failed to load memory: {e}")

    def clear_short_term(self):
        """Clear short-term memory."""
        self.short_term.clear()

    def persist(self):
        """Force persist memory to disk."""
        self._save_memory()
