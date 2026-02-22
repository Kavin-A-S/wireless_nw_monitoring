"""
WirelessGuard AI - Anomaly Detection Engine
Multi-layered anomaly detection combining rule-based and statistical methods.
"""

import logging
import math
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple


class AnomalyDetector:
    """
    Anomaly detection engine for wireless network monitoring.

    Detection methods:
    1. Threshold-based: Static thresholds for known attack patterns
    2. Statistical: Deviation from learned baseline
    3. Behavioral: Changes in device/network behavior over time
    4. Correlation: Cross-source anomaly correlation
    """

    def __init__(self, config: Dict[str, Any]):
        self.logger = logging.getLogger("wirelessguard.detection")
        self.config = config.get("anomaly_detection", {})

        # Thresholds
        self.deauth_threshold = self.config.get("deauth_threshold", 5)
        self.deauth_window = self.config.get("deauth_window", 60)
        self.beacon_flood_threshold = self.config.get("beacon_flood_threshold", 100)
        self.signal_anomaly_threshold = self.config.get("signal_anomaly_threshold", 20)
        self.unusual_traffic_threshold = self.config.get("unusual_traffic_threshold", 1000)

        # Known/trusted networks
        known_nets = self.config.get("known_networks", [])
        self.known_ssids = {n["ssid"] for n in known_nets if n.get("ssid")}
        self.known_bssids = {n["bssid"] for n in known_nets if n.get("bssid")}
        self.known_encryption = {
            n["ssid"]: n.get("encryption", "WPA2")
            for n in known_nets if n.get("ssid")
        }

        # Tracking state
        self._deauth_history: deque = deque(maxlen=1000)
        self._device_signal_history: Dict[str, deque] = defaultdict(
            lambda: deque(maxlen=50)
        )
        self._ap_history: Dict[str, Dict] = {}
        self._traffic_history: deque = deque(maxlen=100)
        self._seen_devices: Dict[str, Dict] = {}
        self._alert_cooldowns: Dict[str, float] = {}
        self._total_anomalies = 0
        self._total_scans = 0

    def detect_all(
        self,
        kismet_data: Optional[Dict] = None,
        wireshark_data: Optional[Dict] = None,
        aircrack_data: Optional[Dict] = None,
    ) -> List[Dict[str, Any]]:
        """
        Run all anomaly detection checks.
        Returns a list of detected anomalies.
        """
        anomalies = []

        if wireshark_data:
            anomalies.extend(self._detect_deauth_flood(wireshark_data))
            anomalies.extend(self._detect_unusual_traffic(wireshark_data))
            anomalies.extend(self._detect_beacon_flood(wireshark_data))
            anomalies.extend(self._detect_suspicious_dns(wireshark_data))

        if aircrack_data:
            anomalies.extend(self._detect_weak_encryption(aircrack_data))
            anomalies.extend(self._detect_rogue_ap(aircrack_data))
            anomalies.extend(self._detect_evil_twin(aircrack_data))
            anomalies.extend(self._detect_new_devices(aircrack_data))

        if kismet_data:
            anomalies.extend(self._detect_signal_anomaly(kismet_data))
            anomalies.extend(self._detect_kismet_alerts(kismet_data))

        # Cross-source correlation
        if wireshark_data and aircrack_data:
            anomalies.extend(
                self._correlate_deauth_with_new_ap(wireshark_data, aircrack_data)
            )

        # Filter by cooldown
        anomalies = self._apply_cooldowns(anomalies)

        self._total_scans += 1
        self._total_anomalies += len(anomalies)

        self.logger.info(f"Anomaly detection: {len(anomalies)} anomalies found")
        return anomalies

    def _detect_deauth_flood(self, wireshark_data: Dict) -> List[Dict]:
        """Detect deauthentication flood attacks."""
        anomalies = []
        deauth_count = wireshark_data.get("deauth_count", 0)

        # Track deauth history
        self._deauth_history.append({
            "timestamp": time.time(),
            "count": deauth_count,
        })

        # Calculate deauth rate over window
        window_start = time.time() - self.deauth_window
        recent_deauths = sum(
            entry["count"]
            for entry in self._deauth_history
            if entry["timestamp"] > window_start
        )

        if recent_deauths > self.deauth_threshold:
            severity = "CRITICAL" if recent_deauths > self.deauth_threshold * 5 else "HIGH"
            anomalies.append({
                "type": "DEAUTH_FLOOD",
                "severity": severity,
                "description": (
                    f"Deauthentication flood detected: {recent_deauths} frames "
                    f"in {self.deauth_window}s window (threshold: {self.deauth_threshold})"
                ),
                "evidence": {
                    "deauth_count": recent_deauths,
                    "window_seconds": self.deauth_window,
                    "rate_per_second": round(recent_deauths / self.deauth_window, 2),
                },
                "recommendation": (
                    "Enable 802.11w PMF. Identify source MAC. "
                    "Consider switching channels or bands."
                ),
                "timestamp": datetime.now().isoformat(),
            })

        return anomalies

    def _detect_unusual_traffic(self, wireshark_data: Dict) -> List[Dict]:
        """Detect unusual traffic volume or patterns."""
        anomalies = []
        summary = wireshark_data.get("summary", {})
        total_packets = summary.get("total_packets", 0)
        capture_duration = wireshark_data.get("capture_duration", 1)

        packets_per_minute = (total_packets / max(capture_duration, 1)) * 60

        # Track traffic history
        self._traffic_history.append({
            "timestamp": time.time(),
            "ppm": packets_per_minute,
        })

        # Calculate moving average
        if len(self._traffic_history) >= 5:
            avg_ppm = sum(
                t["ppm"] for t in self._traffic_history
            ) / len(self._traffic_history)

            # Detect spike (more than 3x average)
            if packets_per_minute > avg_ppm * 3 and packets_per_minute > 100:
                anomalies.append({
                    "type": "TRAFFIC_SPIKE",
                    "severity": "MEDIUM",
                    "description": (
                        f"Traffic spike: {packets_per_minute:.0f} packets/min "
                        f"(avg: {avg_ppm:.0f} packets/min, {packets_per_minute/max(avg_ppm,1):.1f}x normal)"
                    ),
                    "evidence": {
                        "current_ppm": round(packets_per_minute),
                        "average_ppm": round(avg_ppm),
                        "ratio": round(packets_per_minute / max(avg_ppm, 1), 2),
                    },
                    "recommendation": "Investigate traffic source. Check for data exfiltration or DDoS.",
                    "timestamp": datetime.now().isoformat(),
                })

        # Absolute threshold
        if packets_per_minute > self.unusual_traffic_threshold:
            anomalies.append({
                "type": "HIGH_TRAFFIC_VOLUME",
                "severity": "MEDIUM",
                "description": (
                    f"High traffic volume: {packets_per_minute:.0f} packets/min "
                    f"(threshold: {self.unusual_traffic_threshold})"
                ),
                "evidence": {"packets_per_minute": round(packets_per_minute)},
                "recommendation": "Review top talkers and protocol distribution.",
                "timestamp": datetime.now().isoformat(),
            })

        return anomalies

    def _detect_beacon_flood(self, wireshark_data: Dict) -> List[Dict]:
        """Detect beacon frame flooding."""
        anomalies = []
        beacons = wireshark_data.get("beacons", [])
        capture_duration = wireshark_data.get("capture_duration", 1)

        # Check for excessive beacon frames from single source
        beacon_per_ap = defaultdict(int)
        for b in beacons:
            beacon_per_ap[b.get("bssid", "")] += 1

        for bssid, count in beacon_per_ap.items():
            rate = count / max(capture_duration, 1)
            if rate > self.beacon_flood_threshold:
                anomalies.append({
                    "type": "BEACON_FLOOD",
                    "severity": "MEDIUM",
                    "description": (
                        f"Beacon flood from {bssid}: {rate:.0f} beacons/sec "
                        f"(threshold: {self.beacon_flood_threshold})"
                    ),
                    "evidence": {"bssid": bssid, "rate": round(rate, 2)},
                    "recommendation": "May indicate beacon stuffing attack or misconfigured AP.",
                    "timestamp": datetime.now().isoformat(),
                })

        return anomalies

    def _detect_suspicious_dns(self, wireshark_data: Dict) -> List[Dict]:
        """Detect suspicious DNS activity."""
        anomalies = []
        dns_queries = wireshark_data.get("dns_queries", [])

        if not dns_queries:
            return anomalies

        # Check for DNS tunneling indicators
        long_queries = [
            q for q in dns_queries
            if len(q.get("query", "")) > 60
        ]
        if len(long_queries) > 5:
            anomalies.append({
                "type": "DNS_TUNNELING_SUSPECT",
                "severity": "HIGH",
                "description": (
                    f"{len(long_queries)} unusually long DNS queries detected. "
                    "Possible DNS tunneling."
                ),
                "evidence": {
                    "long_query_count": len(long_queries),
                    "sample_domains": [
                        q.get("query", "")[:50] for q in long_queries[:3]
                    ],
                },
                "recommendation": "Investigate for DNS tunneling. Check for data exfiltration.",
                "timestamp": datetime.now().isoformat(),
            })

        # High volume DNS from single source
        source_counts = defaultdict(int)
        for q in dns_queries:
            src = q.get("source_ip", "")
            if src:
                source_counts[src] += 1

        for src, count in source_counts.items():
            if count > 50:
                anomalies.append({
                    "type": "EXCESSIVE_DNS",
                    "severity": "LOW",
                    "description": f"High DNS query volume from {src}: {count} queries",
                    "evidence": {"source": src, "query_count": count},
                    "recommendation": "May indicate DNS-based C2 communication or misconfigured client.",
                    "timestamp": datetime.now().isoformat(),
                })

        return anomalies

    def _detect_weak_encryption(self, aircrack_data: Dict) -> List[Dict]:
        """Detect networks with weak or no encryption."""
        anomalies = []

        if not self.config.get("weak_encryption_alert", True):
            return anomalies

        for ap in aircrack_data.get("access_points", []):
            privacy = ap.get("privacy", "").upper()
            essid = ap.get("essid", "Hidden")

            if "OPN" in privacy or not privacy:
                anomalies.append({
                    "type": "OPEN_NETWORK",
                    "severity": "HIGH",
                    "description": f"Open network detected: '{essid}' ({ap.get('bssid', '')})",
                    "evidence": {
                        "essid": essid,
                        "bssid": ap.get("bssid", ""),
                        "channel": ap.get("channel", ""),
                    },
                    "recommendation": "Open networks expose all traffic. Enable WPA2/WPA3.",
                    "timestamp": datetime.now().isoformat(),
                })
            elif "WEP" in privacy:
                anomalies.append({
                    "type": "WEP_NETWORK",
                    "severity": "CRITICAL",
                    "description": f"WEP-encrypted network: '{essid}' - easily crackable",
                    "evidence": {
                        "essid": essid,
                        "bssid": ap.get("bssid", ""),
                        "privacy": privacy,
                    },
                    "recommendation": "WEP is broken. Upgrade to WPA2 or WPA3 immediately.",
                    "timestamp": datetime.now().isoformat(),
                })

        return anomalies

    def _detect_rogue_ap(self, aircrack_data: Dict) -> List[Dict]:
        """Detect potential rogue access points."""
        anomalies = []

        if not self.config.get("rogue_ap_detection", True):
            return anomalies

        for ap in aircrack_data.get("access_points", []):
            essid = ap.get("essid", "")
            bssid = ap.get("bssid", "")

            if not essid or essid == "Hidden":
                continue

            # Check if this AP's SSID mimics known networks
            # but has different BSSID
            if essid in self.known_ssids:
                if bssid and self.known_bssids and bssid not in self.known_bssids:
                    # Known SSID but unknown BSSID = potential rogue
                    anomalies.append({
                        "type": "ROGUE_AP_SUSPECTED",
                        "severity": "HIGH",
                        "description": (
                            f"Potential rogue AP: '{essid}' with unknown "
                            f"BSSID {bssid}"
                        ),
                        "evidence": {
                            "essid": essid,
                            "bssid": bssid,
                            "known_bssids": list(self.known_bssids),
                        },
                        "recommendation": (
                            "Verify AP legitimacy. Compare with infrastructure records."
                        ),
                        "timestamp": datetime.now().isoformat(),
                    })

        return anomalies

    def _detect_evil_twin(self, aircrack_data: Dict) -> List[Dict]:
        """Detect evil twin attacks (duplicate SSIDs)."""
        anomalies = []

        if not self.config.get("evil_twin_detection", True):
            return anomalies

        ssid_map: Dict[str, List[Dict]] = defaultdict(list)
        for ap in aircrack_data.get("access_points", []):
            essid = ap.get("essid", "")
            if essid and essid != "Hidden":
                ssid_map[essid].append(ap)

        for ssid, aps in ssid_map.items():
            if ssid in self.known_ssids and len(aps) > 1:
                # Multiple APs with same known SSID
                bssids = [ap.get("bssid", "") for ap in aps]
                privacies = [ap.get("privacy", "") for ap in aps]

                # Check for encryption mismatch (strong evil twin indicator)
                if len(set(privacies)) > 1:
                    anomalies.append({
                        "type": "EVIL_TWIN_ENCRYPTION_MISMATCH",
                        "severity": "CRITICAL",
                        "description": (
                            f"Evil twin suspected: '{ssid}' has multiple APs "
                            f"with different encryption ({', '.join(set(privacies))})"
                        ),
                        "evidence": {
                            "ssid": ssid,
                            "bssids": bssids,
                            "encryptions": privacies,
                        },
                        "recommendation": (
                            "CRITICAL: Evil twin with encryption downgrade detected. "
                            "Alert all users immediately. Identify attacker device."
                        ),
                        "timestamp": datetime.now().isoformat(),
                    })

        return anomalies

    def _detect_new_devices(self, aircrack_data: Dict) -> List[Dict]:
        """Detect new/previously unseen devices."""
        anomalies = []

        if not self.config.get("new_device_alert", True):
            return anomalies

        new_count = 0
        for client in aircrack_data.get("clients", []):
            mac = client.get("station_mac", "")
            if mac and mac not in self._seen_devices:
                self._seen_devices[mac] = {
                    "first_seen": datetime.now().isoformat(),
                    "bssid": client.get("bssid", ""),
                }
                new_count += 1
            elif mac:
                self._seen_devices[mac]["last_seen"] = datetime.now().isoformat()

        if new_count > 0 and len(self._seen_devices) > 5:
            # Only alert after initial baseline
            anomalies.append({
                "type": "NEW_DEVICES",
                "severity": "INFO",
                "description": f"{new_count} new device(s) appeared on the network",
                "evidence": {"new_device_count": new_count},
                "recommendation": "Review new devices for authorization.",
                "timestamp": datetime.now().isoformat(),
            })

        return anomalies

    def _detect_signal_anomaly(self, kismet_data: Dict) -> List[Dict]:
        """Detect unusual signal strength changes."""
        anomalies = []

        for ap in kismet_data.get("access_points", []):
            bssid = ap.get("bssid", "")
            signal = ap.get("signal_dbm", 0)

            if not bssid or signal == 0:
                continue

            history = self._device_signal_history[bssid]
            history.append(signal)

            if len(history) >= 5:
                avg_signal = sum(history) / len(history)
                deviation = abs(signal - avg_signal)

                if deviation > self.signal_anomaly_threshold:
                    anomalies.append({
                        "type": "SIGNAL_ANOMALY",
                        "severity": "MEDIUM",
                        "description": (
                            f"Signal anomaly for {bssid}: "
                            f"current {signal} dBm, avg {avg_signal:.0f} dBm "
                            f"(deviation: {deviation:.0f} dBm)"
                        ),
                        "evidence": {
                            "bssid": bssid,
                            "current_signal": signal,
                            "average_signal": round(avg_signal),
                            "deviation": round(deviation),
                        },
                        "recommendation": (
                            "Large signal change may indicate AP relocation, "
                            "interference, or evil twin at different location."
                        ),
                        "timestamp": datetime.now().isoformat(),
                    })

        return anomalies

    def _detect_kismet_alerts(self, kismet_data: Dict) -> List[Dict]:
        """Forward relevant Kismet built-in alerts."""
        anomalies = []

        for alert in kismet_data.get("alerts", []):
            if not isinstance(alert, dict):
                continue

            alert_type = alert.get("type", "")
            if alert_type in [
                "APSPOOF",
                "BSSTIMESTAMP",
                "CHANCHANGE",
                "DEAUTHFLOOD",
                "DISASSOCTRAFFIC",
                "WPSBRUTE",
            ]:
                anomalies.append({
                    "type": f"KISMET_{alert_type}",
                    "severity": "HIGH" if alert_type in ["APSPOOF", "DEAUTHFLOOD"] else "MEDIUM",
                    "description": alert.get("text", alert_type),
                    "evidence": {
                        "kismet_alert_type": alert_type,
                        "source_mac": alert.get("source_mac", ""),
                        "dest_mac": alert.get("dest_mac", ""),
                    },
                    "recommendation": f"Kismet alert: Investigate {alert_type} event.",
                    "timestamp": datetime.now().isoformat(),
                })

        return anomalies

    def _correlate_deauth_with_new_ap(
        self, wireshark_data: Dict, aircrack_data: Dict
    ) -> List[Dict]:
        """
        Correlate deauth attacks with appearance of new APs.
        This pattern indicates an evil twin + deauth attack combo.
        """
        anomalies = []
        deauth_count = wireshark_data.get("deauth_count", 0)

        if deauth_count <= self.deauth_threshold:
            return anomalies

        # Look for new APs using known SSIDs
        for ap in aircrack_data.get("access_points", []):
            essid = ap.get("essid", "")
            bssid = ap.get("bssid", "")

            if essid in self.known_ssids and bssid not in self.known_bssids:
                anomalies.append({
                    "type": "DEAUTH_EVIL_TWIN_COMBO",
                    "severity": "CRITICAL",
                    "description": (
                        f"CRITICAL CORRELATION: Deauth flood ({deauth_count} frames) "
                        f"detected alongside unknown AP broadcasting '{essid}' "
                        f"({bssid}). This is a classic evil twin forced-reconnection attack."
                    ),
                    "evidence": {
                        "deauth_count": deauth_count,
                        "rogue_ssid": essid,
                        "rogue_bssid": bssid,
                    },
                    "recommendation": (
                        "IMMEDIATE ACTION: "
                        "1) Alert all users to disconnect from WiFi; "
                        "2) Locate and remove rogue AP; "
                        "3) Enable 802.11w on legitimate APs; "
                        "4) Check for credential theft."
                    ),
                    "timestamp": datetime.now().isoformat(),
                })

        return anomalies

    def _apply_cooldowns(
        self, anomalies: List[Dict], cooldown: int = 300
    ) -> List[Dict]:
        """Apply cooldown to prevent alert fatigue."""
        filtered = []
        now = time.time()

        for anomaly in anomalies:
            key = f"{anomaly['type']}_{anomaly.get('evidence', {}).get('bssid', 'global')}"
            last_alert = self._alert_cooldowns.get(key, 0)

            if now - last_alert > cooldown:
                self._alert_cooldowns[key] = now
                filtered.append(anomaly)

        return filtered

    def get_statistics(self) -> Dict[str, Any]:
        """Get detector statistics."""
        return {
            "total_anomalies": self._total_anomalies,
            "total_scans": self._total_scans,
            "tracked_devices": len(self._seen_devices),
            "deauth_history_size": len(self._deauth_history),
            "traffic_history_size": len(self._traffic_history),
            "signal_tracked_aps": len(self._device_signal_history),
            "active_cooldowns": len(self._alert_cooldowns),
        }
