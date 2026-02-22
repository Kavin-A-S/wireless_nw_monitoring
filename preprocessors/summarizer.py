"""
WirelessGuard AI - Data Preprocessor & Summarizer
Converts raw collector outputs into structured, security-relevant summaries
suitable for AI agent consumption.
"""

import json
import logging
import os
import re
from datetime import datetime
from typing import Any, Dict, List, Optional


class DataPreprocessor:
    """
    Preprocesses and summarizes raw data from all collectors into
    clean, structured summaries ready for AI agent reasoning.

    Key responsibilities:
    - Remove noise and irrelevant data
    - Strip sensitive payloads
    - Extract security-relevant indicators
    - Create concise summaries for LLM consumption
    - Merge and correlate data across sources
    """

    def __init__(self, config: Dict[str, Any]):
        self.logger = logging.getLogger("wirelessguard.preprocessor")
        self.config = config
        self.known_networks = config.get("anomaly_detection", {}).get(
            "known_networks", []
        )
        self._known_ssids = {n["ssid"] for n in self.known_networks if n.get("ssid")}
        self._known_bssids = {n["bssid"] for n in self.known_networks if n.get("bssid")}

    def process_all(
        self,
        kismet_data: Optional[Dict[str, Any]] = None,
        wireshark_data: Optional[Dict[str, Any]] = None,
        aircrack_data: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Process data from all collectors and produce a unified summary.
        This is the main entry point for the preprocessor.
        """
        summary = {
            "timestamp": datetime.now().isoformat(),
            "collection_window": f"{datetime.now().strftime('%H:%M:%S')}",
            "sources_active": [],
            "network_landscape": {},
            "security_indicators": {},
            "traffic_analysis": {},
            "device_inventory": {},
            "alerts_from_tools": [],
            "ai_analysis_prompt": "",
        }

        # Process each source
        if kismet_data:
            summary["sources_active"].append("kismet")
            kismet_summary = self._process_kismet(kismet_data)
            self._merge_into_summary(summary, kismet_summary, "kismet")

        if wireshark_data:
            summary["sources_active"].append("wireshark")
            wireshark_summary = self._process_wireshark(wireshark_data)
            self._merge_into_summary(summary, wireshark_summary, "wireshark")

        if aircrack_data:
            summary["sources_active"].append("aircrack-ng")
            aircrack_summary = self._process_aircrack(aircrack_data)
            self._merge_into_summary(summary, aircrack_summary, "aircrack")

        # Generate unified security indicators
        summary["security_indicators"] = self._generate_security_indicators(
            kismet_data, wireshark_data, aircrack_data
        )

        # Build the AI analysis prompt
        summary["ai_analysis_prompt"] = self._build_analysis_prompt(summary)

        return summary

    def _process_kismet(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Process Kismet data into a clean summary."""
        result = {
            "access_points": [],
            "device_count": 0,
            "alerts": [],
            "encryption_stats": {},
            "channel_usage": {},
        }

        # Process access points
        aps = data.get("access_points", [])
        for ap in aps:
            cleaned_ap = {
                "bssid": ap.get("bssid", "unknown"),
                "ssid": ap.get("last_ssid", ap.get("name", "Hidden")),
                "channel": ap.get("channel", "?"),
                "signal_dbm": ap.get("signal_dbm", 0),
                "encryption": self._interpret_kismet_crypt(ap.get("encryption", 0)),
                "num_clients": ap.get("num_clients", 0),
                "total_packets": ap.get("total_packets", 0),
                "manufacturer": ap.get("manufacturer", ""),
                "is_known": self._is_known_network(
                    ap.get("last_ssid", ap.get("name", "")),
                    ap.get("bssid", ""),
                ),
            }
            result["access_points"].append(cleaned_ap)

        # Summary stats from Kismet
        kismet_summary = data.get("summary", {})
        result["encryption_stats"] = kismet_summary.get("encryption_breakdown", {})
        result["channel_usage"] = kismet_summary.get("channel_distribution", {})
        result["device_count"] = kismet_summary.get("total_devices", len(aps))

        # Process alerts
        for alert in data.get("alerts", []):
            if isinstance(alert, dict):
                result["alerts"].append({
                    "type": alert.get("type", "unknown"),
                    "message": alert.get("text", ""),
                    "severity": alert.get("severity", 0),
                    "source": "kismet",
                })

        return result

    def _process_wireshark(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Process Wireshark/TShark data into a clean summary."""
        result = {
            "traffic_overview": {},
            "protocol_distribution": {},
            "security_events": {},
            "dns_summary": {},
            "beacon_summary": {},
        }

        summary = data.get("summary", {})

        # Traffic overview
        result["traffic_overview"] = {
            "total_packets": summary.get("total_packets", 0),
            "capture_duration": data.get("capture_duration", 0),
            "packets_per_second": (
                round(
                    summary.get("total_packets", 0)
                    / max(data.get("capture_duration", 1), 1),
                    2,
                )
            ),
        }

        # Protocol distribution
        result["protocol_distribution"] = data.get("protocol_stats", {})

        # Security-relevant events
        result["security_events"] = {
            "deauth_frames": data.get("deauth_count", 0),
            "eapol_frames": data.get("eapol_count", 0),
            "deauth_attack_likely": data.get("deauth_count", 0) > self.config.get(
                "anomaly_detection", {}
            ).get("deauth_threshold", 5),
        }

        # DNS summary (sanitized - only domains, no IPs logged to AI)
        dns_queries = data.get("dns_queries", [])
        domains = {}
        suspicious_domains = []
        for q in dns_queries:
            domain = q.get("query", "")
            if domain:
                domains[domain] = domains.get(domain, 0) + 1
                # Flag potentially suspicious domains
                if self._is_suspicious_domain(domain):
                    suspicious_domains.append(domain)

        result["dns_summary"] = {
            "unique_domains": len(domains),
            "top_domains": dict(
                sorted(domains.items(), key=lambda x: x[1], reverse=True)[:15]
            ),
            "suspicious_domains": suspicious_domains[:10],
        }

        # Beacon summary
        beacons = data.get("beacons", [])
        result["beacon_summary"] = {
            "unique_aps_beaconing": len(beacons),
            "networks": [
                {
                    "bssid": b.get("bssid", ""),
                    "ssid": b.get("ssid", "Hidden"),
                    "channel": b.get("channel", ""),
                    "signal": b.get("signal_dbm", ""),
                }
                for b in beacons[:30]
            ],
        }

        return result

    def _process_aircrack(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Process Aircrack-ng data into a clean summary."""
        result = {
            "networks_discovered": [],
            "client_associations": [],
            "encryption_assessment": {},
            "weak_networks": [],
        }

        aps = data.get("access_points", [])
        clients = data.get("clients", [])
        summary_data = data.get("summary", {})

        # Process networks
        for ap in aps:
            network = {
                "essid": ap.get("essid", "Hidden"),
                "bssid": ap.get("bssid", ""),
                "channel": ap.get("channel", ""),
                "privacy": ap.get("privacy", "Unknown"),
                "cipher": ap.get("cipher", ""),
                "auth": ap.get("authentication", ""),
                "power": ap.get("power", ""),
                "beacons": ap.get("beacons", ""),
                "encryption_score": ap.get("encryption_score", {}),
                "is_known": self._is_known_network(
                    ap.get("essid", ""), ap.get("bssid", "")
                ),
            }
            result["networks_discovered"].append(network)

        # Client associations
        for client in clients:
            assoc = {
                "client_mac": self._anonymize_mac(client.get("station_mac", "")),
                "connected_to": client.get("bssid", ""),
                "signal": client.get("power", ""),
                "packets": client.get("packets", ""),
                "probing_for": client.get("probed_essids", []),
            }
            result["client_associations"].append(assoc)

        # Encryption assessment
        result["encryption_assessment"] = summary_data.get(
            "encryption_breakdown", {}
        )
        result["weak_networks"] = summary_data.get("weak_networks", [])

        return result

    def _merge_into_summary(
        self, summary: Dict, source_data: Dict, source_name: str
    ):
        """Merge processed source data into the unified summary."""
        if source_name == "kismet":
            summary["network_landscape"]["kismet_aps"] = source_data.get(
                "access_points", []
            )
            summary["network_landscape"]["kismet_device_count"] = source_data.get(
                "device_count", 0
            )
            summary["network_landscape"]["encryption_stats_kismet"] = source_data.get(
                "encryption_stats", {}
            )
            summary["alerts_from_tools"].extend(source_data.get("alerts", []))

        elif source_name == "wireshark":
            summary["traffic_analysis"] = source_data.get("traffic_overview", {})
            summary["traffic_analysis"]["protocols"] = source_data.get(
                "protocol_distribution", {}
            )
            summary["traffic_analysis"]["security_events"] = source_data.get(
                "security_events", {}
            )
            summary["traffic_analysis"]["dns"] = source_data.get("dns_summary", {})

        elif source_name == "aircrack":
            summary["network_landscape"]["aircrack_networks"] = source_data.get(
                "networks_discovered", []
            )
            summary["device_inventory"]["client_associations"] = source_data.get(
                "client_associations", []
            )
            summary["network_landscape"]["encryption_assessment"] = source_data.get(
                "encryption_assessment", {}
            )
            summary["network_landscape"]["weak_networks"] = source_data.get(
                "weak_networks", []
            )

    def _generate_security_indicators(
        self,
        kismet_data: Optional[Dict],
        wireshark_data: Optional[Dict],
        aircrack_data: Optional[Dict],
    ) -> Dict[str, Any]:
        """Generate unified security indicators from all sources."""
        indicators = {
            "risk_level": "LOW",
            "issues_found": [],
            "deauth_activity": False,
            "weak_encryption_present": False,
            "rogue_ap_suspected": False,
            "evil_twin_suspected": False,
            "new_devices_detected": False,
            "unusual_traffic": False,
        }

        issues = []

        # Check for deauth activity
        if wireshark_data:
            deauth = wireshark_data.get("deauth_count", 0)
            threshold = self.config.get("anomaly_detection", {}).get(
                "deauth_threshold", 5
            )
            if deauth > threshold:
                indicators["deauth_activity"] = True
                issues.append({
                    "type": "DEAUTH_FLOOD",
                    "severity": "HIGH",
                    "detail": f"{deauth} deauthentication frames detected "
                              f"(threshold: {threshold})",
                    "recommendation": "Possible deauthentication attack in progress. "
                                      "Investigate source MAC addresses.",
                })

        # Check for weak encryption
        if aircrack_data:
            weak = aircrack_data.get("summary", {}).get("weak_networks", [])
            if weak:
                indicators["weak_encryption_present"] = True
                for wn in weak:
                    issues.append({
                        "type": "WEAK_ENCRYPTION",
                        "severity": "MEDIUM" if wn.get("privacy", "") != "OPN" else "HIGH",
                        "detail": f"Network '{wn.get('essid', 'Hidden')}' "
                                  f"uses {wn.get('privacy', 'unknown')} encryption",
                        "recommendation": wn.get("reason", "Upgrade encryption"),
                    })

        # Check for evil twin (duplicate SSIDs with different BSSIDs)
        self._check_evil_twin(kismet_data, aircrack_data, indicators, issues)

        # Determine overall risk level
        if any(i["severity"] == "CRITICAL" for i in issues):
            indicators["risk_level"] = "CRITICAL"
        elif any(i["severity"] == "HIGH" for i in issues):
            indicators["risk_level"] = "HIGH"
        elif any(i["severity"] == "MEDIUM" for i in issues):
            indicators["risk_level"] = "MEDIUM"
        else:
            indicators["risk_level"] = "LOW"

        indicators["issues_found"] = issues
        indicators["total_issues"] = len(issues)

        return indicators

    def _check_evil_twin(
        self,
        kismet_data: Optional[Dict],
        aircrack_data: Optional[Dict],
        indicators: Dict,
        issues: List,
    ):
        """Detect potential evil twin APs."""
        ssid_to_bssids: Dict[str, Set[str]] = {}

        # Collect from Kismet
        if kismet_data:
            for ap in kismet_data.get("access_points", []):
                ssid = ap.get("last_ssid", ap.get("name", ""))
                bssid = ap.get("bssid", "")
                if ssid and bssid:
                    ssid_to_bssids.setdefault(ssid, set()).add(bssid)

        # Collect from Aircrack
        if aircrack_data:
            for ap in aircrack_data.get("access_points", []):
                ssid = ap.get("essid", "")
                bssid = ap.get("bssid", "")
                if ssid and bssid:
                    ssid_to_bssids.setdefault(ssid, set()).add(bssid)

        # Check for known networks with duplicate BSSIDs
        for ssid, bssids in ssid_to_bssids.items():
            if ssid in self._known_ssids and len(bssids) > 1:
                indicators["evil_twin_suspected"] = True
                issues.append({
                    "type": "EVIL_TWIN_SUSPECTED",
                    "severity": "CRITICAL",
                    "detail": (
                        f"Known network '{ssid}' detected with multiple BSSIDs: "
                        f"{', '.join(bssids)}. Possible evil twin attack."
                    ),
                    "recommendation": (
                        "Verify all access points for this SSID. "
                        "Compare MAC addresses with known infrastructure. "
                        "Alert users to verify network before connecting."
                    ),
                })

    def _build_analysis_prompt(self, summary: Dict[str, Any]) -> str:
        """
        Build a structured prompt for the AI agent to analyze.
        This is the core interface between preprocessed data and the LLM.
        """
        parts = []
        parts.append("=== WIRELESS NETWORK MONITORING REPORT ===")
        parts.append(f"Timestamp: {summary['timestamp']}")
        parts.append(f"Active Sources: {', '.join(summary['sources_active'])}")
        parts.append("")

        # Network Landscape
        landscape = summary.get("network_landscape", {})
        if landscape:
            parts.append("--- NETWORK LANDSCAPE ---")

            # From Aircrack
            aircrack_nets = landscape.get("aircrack_networks", [])
            if aircrack_nets:
                parts.append(f"Networks discovered (aircrack-ng): {len(aircrack_nets)}")
                for net in aircrack_nets[:20]:
                    enc_info = net.get("encryption_score", {})
                    rating = enc_info.get("rating", "?") if isinstance(enc_info, dict) else "?"
                    parts.append(
                        f"  • {net.get('essid', 'Hidden'):<25} "
                        f"CH:{net.get('channel', '?'):<4} "
                        f"{net.get('privacy', '?'):<8} "
                        f"[{rating}] "
                        f"{'⚠ KNOWN' if net.get('is_known') else ''}"
                    )

            # Weak networks
            weak = landscape.get("weak_networks", [])
            if weak:
                parts.append(f"\n⚠ WEAK ENCRYPTION NETWORKS ({len(weak)}):")
                for wn in weak:
                    parts.append(
                        f"  ✗ {wn.get('essid', 'Hidden')} - "
                        f"{wn.get('privacy', '?')} - {wn.get('reason', '')}"
                    )
            parts.append("")

        # Traffic Analysis
        traffic = summary.get("traffic_analysis", {})
        if traffic:
            parts.append("--- TRAFFIC ANALYSIS ---")
            parts.append(f"Total packets: {traffic.get('total_packets', 0)}")
            parts.append(
                f"Rate: {traffic.get('packets_per_second', 0)} packets/sec"
            )

            sec_events = traffic.get("security_events", {})
            if sec_events:
                parts.append(f"Deauth frames: {sec_events.get('deauth_frames', 0)}")
                parts.append(f"EAPOL frames: {sec_events.get('eapol_frames', 0)}")
                if sec_events.get("deauth_attack_likely"):
                    parts.append("⚠ DEAUTH ATTACK LIKELY!")

            dns = traffic.get("dns", {})
            if dns:
                parts.append(f"Unique DNS domains: {dns.get('unique_domains', 0)}")
                suspicious = dns.get("suspicious_domains", [])
                if suspicious:
                    parts.append(f"⚠ Suspicious domains: {', '.join(suspicious)}")
            parts.append("")

        # Security Indicators
        indicators = summary.get("security_indicators", {})
        if indicators:
            parts.append("--- SECURITY INDICATORS ---")
            parts.append(f"Overall Risk Level: {indicators.get('risk_level', 'UNKNOWN')}")
            parts.append(f"Total Issues: {indicators.get('total_issues', 0)}")

            for issue in indicators.get("issues_found", []):
                parts.append(
                    f"  [{issue['severity']}] {issue['type']}: {issue['detail']}"
                )
            parts.append("")

        # Tool Alerts
        alerts = summary.get("alerts_from_tools", [])
        if alerts:
            parts.append(f"--- TOOL ALERTS ({len(alerts)}) ---")
            for alert in alerts[:10]:
                parts.append(
                    f"  [{alert.get('source', '?')}] {alert.get('type', 'unknown')}: "
                    f"{alert.get('message', '')}"
                )
            parts.append("")

        parts.append("=== END OF REPORT ===")
        return "\n".join(parts)

    def _interpret_kismet_crypt(self, crypt_val: Any) -> str:
        """Interpret Kismet's crypt bitmask value."""
        if isinstance(crypt_val, str):
            return crypt_val
        if isinstance(crypt_val, int):
            if crypt_val == 0:
                return "Open"
            if crypt_val & 0x200:
                return "WPA3"
            if crypt_val & 0x100:
                return "WPA2"
            if crypt_val & 0x80:
                return "WPA"
            if crypt_val & 0x10:
                return "WEP"
            return f"Unknown({crypt_val})"
        return "Unknown"

    def _is_known_network(self, ssid: str, bssid: str) -> bool:
        """Check if a network is in the known/trusted list."""
        if ssid and ssid in self._known_ssids:
            return True
        if bssid and bssid in self._known_bssids:
            return True
        return False

    def _is_suspicious_domain(self, domain: str) -> bool:
        """Basic heuristic check for suspicious domains."""
        suspicious_patterns = [
            r'\d{4,}',            # Many numbers
            r'[a-z]{20,}',        # Very long random-looking
            r'\.tk$|\.ml$|\.ga$|\.cf$',  # Free TLDs
            r'bit\.ly|tinyurl',   # URL shorteners
            r'dyndns|no-ip|freedns',  # Dynamic DNS
        ]
        for pattern in suspicious_patterns:
            if re.search(pattern, domain, re.IGNORECASE):
                return True
        return False

    def _anonymize_mac(self, mac: str) -> str:
        """Partially anonymize MAC addresses for privacy."""
        if not mac or len(mac) < 8:
            return mac
        # Keep OUI (first 3 octets), anonymize the rest
        parts = mac.split(":")
        if len(parts) == 6:
            return f"{parts[0]}:{parts[1]}:{parts[2]}:XX:XX:XX"
        return mac
