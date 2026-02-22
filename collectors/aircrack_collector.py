"""
WirelessGuard AI - Aircrack-ng Collector
Performs wireless network scanning and encryption evaluation.
Provides: network discovery, encryption strength, client associations.
"""

import csv
import io
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from .base import BaseCollector


class AircrackCollector(BaseCollector):
    """
    Aircrack-ng suite data collector.
    Uses airodump-ng for scanning and provides:
    - Wireless network discovery
    - Encryption type identification (WPA3/WPA2/WPA/WEP/Open)
    - Client-to-AP associations
    - Signal strength measurements
    - Channel and frequency information
    - Data rate analysis
    """

    def __init__(self, config: Dict[str, Any], workspace_dir: str):
        data_dir = config.get(
            "output_dir", os.path.join(workspace_dir, "data", "aircrack")
        )
        super().__init__("aircrack", config, data_dir)

        self.interface = config.get(
            "capture_interface",
            config.get("monitor_interface", "wlan0mon"),
        )
        self.scan_duration = config.get("scan_duration", 15)
        self.target_bssids = config.get("target_bssids", [])

    def check_availability(self) -> bool:
        """Check if aircrack-ng suite is installed."""
        tools = ["airodump-ng", "aircrack-ng", "airmon-ng"]
        return all(shutil.which(t) is not None for t in tools)

    def check_monitor_mode(self) -> bool:
        """Check if the interface is in monitor mode."""
        try:
            result = subprocess.run(
                ["iwconfig", self.interface],
                capture_output=True,
                text=True,
                timeout=5,
            )
            return "Monitor" in result.stdout
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return False

    def enable_monitor_mode(self, interface: str = "wlan0") -> Optional[str]:
        """
        Enable monitor mode on an interface.
        Returns the monitor interface name.
        """
        try:
            # Kill interfering processes
            subprocess.run(
                ["airmon-ng", "check", "kill"],
                capture_output=True,
                timeout=10,
            )

            # Enable monitor mode
            result = subprocess.run(
                ["airmon-ng", "start", interface],
                capture_output=True,
                text=True,
                timeout=15,
            )

            output = result.stdout
            # Try to extract monitor interface name
            match = re.search(r'\(monitor mode.*?enabled.*?(\w+mon)\)', output)
            if match:
                mon_iface = match.group(1)
            else:
                mon_iface = f"{interface}mon"

            self.interface = mon_iface
            self.logger.info(f"Monitor mode enabled: {mon_iface}")
            return mon_iface

        except Exception as e:
            self.logger.error(f"Failed to enable monitor mode: {e}")
            return None

    def scan_networks(self) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """
        Scan for wireless networks using airodump-ng.
        Returns (access_points, clients) tuple.
        """
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_prefix = os.path.join(self.data_dir, f"scan_{timestamp}")

        # Run airodump-ng for scan_duration seconds
        proc = None
        try:
            args = [
                "airodump-ng",
                self.interface,
                "--write", output_prefix,
                "--output-format", "csv",
                "--write-interval", "1",
            ]

            # Start airodump-ng
            proc = subprocess.Popen(
                args,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                preexec_fn=os.setsid,
            )

            # Wait for scan duration
            time.sleep(self.scan_duration)

        except Exception as e:
            self.logger.error(f"airodump-ng scan failed: {e}")
        finally:
            # Terminate airodump-ng
            if proc:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                    proc.wait(timeout=5)
                except Exception:
                    try:
                        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                    except Exception:
                        pass

        # Parse the CSV output
        csv_file = f"{output_prefix}-01.csv"
        if os.path.exists(csv_file):
            aps, clients = self._parse_airodump_csv(csv_file)
            self._cleanup_scan_files(output_prefix)
            return aps, clients

        # Try alternative file names
        for suffix in ["-01.csv", "-02.csv", ".csv"]:
            alt_file = f"{output_prefix}{suffix}"
            if os.path.exists(alt_file):
                aps, clients = self._parse_airodump_csv(alt_file)
                return aps, clients

        self.logger.warning("No airodump-ng output files found")
        return [], []

    def _parse_airodump_csv(
        self, filepath: str
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Parse airodump-ng CSV output file."""
        access_points = []
        clients = []
        section = None

        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()

            lines = content.split("\n")

            for line in lines:
                line = line.strip()
                if not line:
                    continue

                # Detect sections
                if line.startswith("BSSID") and "Power" in line:
                    section = "ap"
                    continue
                elif line.startswith("Station MAC"):
                    section = "client"
                    continue

                if section == "ap":
                    ap = self._parse_ap_line(line)
                    if ap:
                        access_points.append(ap)
                elif section == "client":
                    client = self._parse_client_line(line)
                    if client:
                        clients.append(client)

        except Exception as e:
            self.logger.error(f"Failed to parse CSV {filepath}: {e}")

        return access_points, clients

    def _parse_ap_line(self, line: str) -> Optional[Dict[str, Any]]:
        """Parse an access point line from airodump CSV."""
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 14:
            return None

        try:
            bssid = parts[0].strip()
            if not re.match(r'^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$', bssid):
                return None

            return {
                "bssid": bssid,
                "first_seen": parts[1].strip(),
                "last_seen": parts[2].strip(),
                "channel": parts[3].strip(),
                "speed": parts[4].strip(),
                "privacy": parts[5].strip(),       # WPA2, WPA, WEP, OPN
                "cipher": parts[6].strip(),         # CCMP, TKIP, etc.
                "authentication": parts[7].strip(), # PSK, MGT, etc.
                "power": parts[8].strip(),          # Signal strength
                "beacons": parts[9].strip(),
                "iv": parts[10].strip(),
                "lan_ip": parts[11].strip(),
                "id_length": parts[12].strip(),
                "essid": parts[13].strip(),
                "encryption_score": self._score_encryption(
                    parts[5].strip(), parts[6].strip(), parts[7].strip()
                ),
            }
        except (IndexError, ValueError):
            return None

    def _parse_client_line(self, line: str) -> Optional[Dict[str, Any]]:
        """Parse a client line from airodump CSV."""
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 6:
            return None

        try:
            mac = parts[0].strip()
            if not re.match(r'^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$', mac):
                return None

            return {
                "station_mac": mac,
                "first_seen": parts[1].strip(),
                "last_seen": parts[2].strip(),
                "power": parts[3].strip(),
                "packets": parts[4].strip(),
                "bssid": parts[5].strip(),
                "probed_essids": (
                    [p.strip() for p in parts[6:] if p.strip()]
                    if len(parts) > 6
                    else []
                ),
            }
        except (IndexError, ValueError):
            return None

    def _score_encryption(
        self, privacy: str, cipher: str, auth: str
    ) -> Dict[str, Any]:
        """
        Score the encryption strength of an AP.
        Returns a score and assessment.
        """
        privacy = privacy.upper()
        cipher = cipher.upper()
        auth = auth.upper()

        if "OPN" in privacy or not privacy:
            return {
                "score": 0,
                "rating": "CRITICAL",
                "reason": "Open network - no encryption",
            }
        elif "WEP" in privacy:
            return {
                "score": 1,
                "rating": "CRITICAL",
                "reason": "WEP encryption - easily crackable",
            }
        elif "WPA" in privacy and "WPA2" not in privacy and "WPA3" not in privacy:
            if "TKIP" in cipher:
                return {
                    "score": 3,
                    "rating": "POOR",
                    "reason": "WPA with TKIP - deprecated and vulnerable",
                }
            return {
                "score": 4,
                "rating": "FAIR",
                "reason": "WPA - outdated, upgrade recommended",
            }
        elif "WPA2" in privacy:
            if "TKIP" in cipher:
                return {
                    "score": 5,
                    "rating": "FAIR",
                    "reason": "WPA2 with TKIP - should use CCMP/AES",
                }
            elif "MGT" in auth:
                return {
                    "score": 9,
                    "rating": "EXCELLENT",
                    "reason": "WPA2 Enterprise - strong security",
                }
            else:
                return {
                    "score": 7,
                    "rating": "GOOD",
                    "reason": "WPA2-PSK with CCMP - acceptable security",
                }
        elif "WPA3" in privacy:
            return {
                "score": 10,
                "rating": "EXCELLENT",
                "reason": "WPA3 - state-of-the-art encryption",
            }
        else:
            return {
                "score": 2,
                "rating": "UNKNOWN",
                "reason": f"Unknown encryption: {privacy}/{cipher}",
            }

    def get_interface_info(self) -> Dict[str, Any]:
        """Get information about the wireless interface."""
        info = {
            "interface": self.interface,
            "monitor_mode": False,
            "driver": "",
            "chipset": "",
        }

        try:
            result = subprocess.run(
                ["airmon-ng"],
                capture_output=True,
                text=True,
                timeout=5,
            )

            for line in result.stdout.split("\n"):
                if self.interface.replace("mon", "") in line:
                    parts = line.split("\t")
                    if len(parts) >= 3:
                        info["driver"] = parts[-2].strip() if len(parts) > 2 else ""
                        info["chipset"] = parts[-1].strip() if len(parts) > 3 else ""

            info["monitor_mode"] = self.check_monitor_mode()

        except Exception as e:
            self.logger.debug(f"Failed to get interface info: {e}")

        return info

    def collect(self) -> Dict[str, Any]:
        """
        Main collection method.
        Scans for networks and evaluates encryption.
        """
        collection = {
            "timestamp": datetime.now().isoformat(),
            "source": "aircrack-ng",
            "interface": self.interface,
            "scan_duration": self.scan_duration,
            "interface_info": {},
            "access_points": [],
            "clients": [],
            "summary": {},
        }

        # Get interface info
        collection["interface_info"] = self.get_interface_info()

        # Scan networks
        aps, clients = self.scan_networks()
        collection["access_points"] = aps
        collection["clients"] = clients

        # Generate summary
        enc_types = {}
        weak_networks = []
        for ap in aps:
            privacy = ap.get("privacy", "Unknown")
            enc_types[privacy] = enc_types.get(privacy, 0) + 1

            score = ap.get("encryption_score", {})
            if isinstance(score, dict) and score.get("score", 10) < 5:
                weak_networks.append({
                    "essid": ap.get("essid", "Hidden"),
                    "bssid": ap.get("bssid", ""),
                    "privacy": privacy,
                    "rating": score.get("rating", ""),
                    "reason": score.get("reason", ""),
                })

        # Channel distribution
        channels = {}
        for ap in aps:
            ch = ap.get("channel", "?")
            channels[ch] = channels.get(ch, 0) + 1

        collection["summary"] = {
            "total_access_points": len(aps),
            "total_clients": len(clients),
            "encryption_breakdown": enc_types,
            "weak_networks": weak_networks,
            "weak_network_count": len(weak_networks),
            "channel_distribution": channels,
            "associated_clients": len(
                [c for c in clients if c.get("bssid", "").strip() not in ["", "(not associated)"]]
            ),
            "unassociated_clients": len(
                [c for c in clients if c.get("bssid", "").strip() in ["", "(not associated)"]]
            ),
        }

        return collection

    def _cleanup_scan_files(self, prefix: str):
        """Clean up temporary scan files."""
        import glob
        for f in glob.glob(f"{prefix}*"):
            try:
                os.remove(f)
            except OSError:
                pass

    def get_status(self) -> Dict[str, Any]:
        """Get collector status."""
        base = self.get_base_status()
        base["interface"] = self.interface
        base["monitor_mode"] = self.check_monitor_mode()
        return base
