"""
WirelessGuard AI - Kismet Collector
Collects wireless network discovery data from Kismet REST API.
Provides: access points, clients, signal data, device activity.
"""

import json
import logging
import os
import shutil
import subprocess
import time
from datetime import datetime
from typing import Any, Dict, List, Optional

try:
    import requests
except ImportError:
    requests = None  # type: ignore

from .base import BaseCollector


class KismetCollector(BaseCollector):
    """
    Kismet data collector.
    Interfaces with Kismet's REST API to gather:
    - Detected wireless networks (SSIDs, BSSIDs)
    - Connected clients/devices
    - Signal strength data
    - Encryption types
    - Channel usage
    - Device manufacturer info
    """

    def __init__(self, config: Dict[str, Any], workspace_dir: str):
        data_dir = config.get(
            "log_dir", os.path.join(workspace_dir, "data", "kismet")
        )
        super().__init__("kismet", config, data_dir)

        self.api_url = config.get("api_url", "http://localhost:2501")
        self.api_key = config.get("api_key", "")
        self.poll_interval = config.get("poll_interval", 15)

        if requests is not None:
            self._session = requests.Session()
            if self.api_key:
                self._session.cookies.set("KISMET", self.api_key)
            self._session.headers.update({"Content-Type": "application/json"})
        else:
            self._session = None

    def check_availability(self) -> bool:
        """Check if Kismet is running and API is accessible."""
        if self._session is None:
            return False
        try:
            resp = self._session.get(
                f"{self.api_url}/system/status.json", timeout=5
            )
            return resp.status_code == 200
        except Exception:
            return False

    def _api_get(self, endpoint: str, params: Optional[Dict] = None) -> Any:
        """Make a GET request to Kismet API."""
        url = f"{self.api_url}{endpoint}"
        try:
            resp = self._session.get(url, params=params, timeout=10)
            resp.raise_for_status()
            return resp.json()
        except requests.RequestException as e:
            self.logger.warning(f"Kismet API request failed ({endpoint}): {e}")
            return None

    def _api_post(self, endpoint: str, data: Optional[Dict] = None) -> Any:
        """Make a POST request to Kismet API."""
        url = f"{self.api_url}{endpoint}"
        try:
            resp = self._session.post(url, json=data, timeout=10)
            resp.raise_for_status()
            return resp.json()
        except requests.RequestException as e:
            self.logger.warning(f"Kismet API POST failed ({endpoint}): {e}")
            return None

    def get_system_status(self) -> Optional[Dict[str, Any]]:
        """Get Kismet system status."""
        return self._api_get("/system/status.json")

    def get_all_devices(self) -> List[Dict[str, Any]]:
        """Get all detected devices from Kismet."""
        # Use the last-time endpoint (works across Kismet versions)
        # Fetch devices seen in the last 5 minutes (300 seconds)
        data = self._api_get("/devices/last-time/-300/devices.json")

        if data and isinstance(data, list):
            return data
        return []

    def get_wifi_access_points(self) -> List[Dict[str, Any]]:
        """Get WiFi access points specifically."""
        fields = [
            "kismet.device.base.macaddr",
            "kismet.device.base.name",
            "kismet.device.base.commonname",
            "kismet.device.base.manuf",
            "kismet.device.base.channel",
            "kismet.device.base.frequency",
            "kismet.device.base.signal/kismet.common.signal.last_signal",
            "kismet.device.base.crypt",
            "kismet.device.base.first_time",
            "kismet.device.base.last_time",
            "kismet.device.base.packets.total",
            "dot11.device/dot11.device.num_associated_clients",
            "dot11.device/dot11.device.last_beaconed_ssid",
            "dot11.device/dot11.device.advertised_ssid_map",
        ]

        data = self._api_post(
            "/devices/views/phydot11_accesspoints/devices.json",
            data={"fields": fields},
        )

        if data and isinstance(data, list):
            return data
        return []

    def get_alerts(self) -> List[Dict[str, Any]]:
        """Get Kismet's built-in alerts."""
        data = self._api_get("/alerts/all_alerts.json")
        if data and isinstance(data, list):
            return data
        return []

    def get_channels(self) -> Optional[Dict[str, Any]]:
        """Get channel usage information."""
        return self._api_get("/channels/channels.json")

    def get_datasources(self) -> List[Dict[str, Any]]:
        """Get configured data sources."""
        data = self._api_get("/datasource/all_sources.json")
        if data and isinstance(data, list):
            return data
        return []

    def collect(self) -> Dict[str, Any]:
        """
        Main collection method.
        Gathers all relevant data from Kismet and returns structured dict.
        """
        collection = {
            "timestamp": datetime.now().isoformat(),
            "source": "kismet",
            "system_status": None,
            "access_points": [],
            "all_devices": [],
            "alerts": [],
            "channels": None,
            "datasources": [],
            "summary": {},
        }

        # Collect system status
        status = self.get_system_status()
        if status:
            collection["system_status"] = {
                "devices_tracked": status.get(
                    "kismet.system.devices.count", 0
                ),
                "uptime": status.get("kismet.system.timestamp.sec", 0),
                "memory_kb": status.get("kismet.system.memory.rss", 0),
            }

        # Collect access points
        aps = self.get_wifi_access_points()
        parsed_aps = []
        for ap in aps:
            parsed_ap = self._parse_access_point(ap)
            if parsed_ap:
                parsed_aps.append(parsed_ap)
        collection["access_points"] = parsed_aps

        # Collect all devices
        devices = self.get_all_devices()
        parsed_devices = []
        for dev in devices:
            parsed_dev = self._parse_device(dev)
            if parsed_dev:
                parsed_devices.append(parsed_dev)
        collection["all_devices"] = parsed_devices

        # Collect alerts
        alerts = self.get_alerts()
        collection["alerts"] = [self._parse_alert(a) for a in alerts[-50:]]

        # Collect channel info
        collection["channels"] = self.get_channels()

        # Collect datasources
        collection["datasources"] = self.get_datasources()

        # Generate summary
        collection["summary"] = {
            "total_access_points": len(parsed_aps),
            "total_devices": len(parsed_devices),
            "total_alerts": len(alerts),
            "encryption_breakdown": self._encryption_breakdown(parsed_aps),
            "channel_distribution": self._channel_distribution(parsed_aps),
        }

        return collection

    def _parse_access_point(self, ap: Any) -> Optional[Dict[str, Any]]:
        """Parse a raw Kismet AP record into structured format."""
        if not isinstance(ap, (list, dict)):
            return None

        try:
            if isinstance(ap, list):
                return {
                    "bssid": ap[0] if len(ap) > 0 else "unknown",
                    "name": ap[1] if len(ap) > 1 else "",
                    "common_name": ap[2] if len(ap) > 2 else "",
                    "manufacturer": ap[3] if len(ap) > 3 else "",
                    "channel": ap[4] if len(ap) > 4 else "",
                    "frequency": ap[5] if len(ap) > 5 else 0,
                    "signal_dbm": ap[6] if len(ap) > 6 else 0,
                    "encryption": ap[7] if len(ap) > 7 else 0,
                    "first_seen": ap[8] if len(ap) > 8 else "",
                    "last_seen": ap[9] if len(ap) > 9 else "",
                    "total_packets": ap[10] if len(ap) > 10 else 0,
                    "num_clients": ap[11] if len(ap) > 11 else 0,
                    "last_ssid": ap[12] if len(ap) > 12 else "",
                }
            else:
                return {
                    "bssid": ap.get("kismet.device.base.macaddr", ""),
                    "name": ap.get("kismet.device.base.name", ""),
                    "manufacturer": ap.get("kismet.device.base.manuf", ""),
                    "channel": ap.get("kismet.device.base.channel", ""),
                    "signal_dbm": ap.get(
                        "kismet.device.base.signal", {}
                    ).get("kismet.common.signal.last_signal", 0),
                    "encryption": ap.get("kismet.device.base.crypt", 0),
                    "total_packets": ap.get(
                        "kismet.device.base.packets.total", 0
                    ),
                }
        except Exception as e:
            self.logger.debug(f"Failed to parse AP: {e}")
            return None

    def _parse_device(self, device: Any) -> Optional[Dict[str, Any]]:
        """Parse a raw Kismet device record."""
        if not isinstance(device, (list, dict)):
            return None

        try:
            if isinstance(device, list):
                return {
                    "mac": device[0] if len(device) > 0 else "",
                    "name": device[1] if len(device) > 1 else "",
                    "type": device[2] if len(device) > 2 else "",
                    "common_name": device[3] if len(device) > 3 else "",
                    "manufacturer": device[4] if len(device) > 4 else "",
                    "channel": device[5] if len(device) > 5 else "",
                    "frequency": device[6] if len(device) > 6 else 0,
                    "signal_dbm": device[7] if len(device) > 7 else 0,
                    "signal_min": device[8] if len(device) > 8 else 0,
                    "signal_max": device[9] if len(device) > 9 else 0,
                    "encryption": device[10] if len(device) > 10 else 0,
                    "first_seen": device[11] if len(device) > 11 else "",
                    "last_seen": device[12] if len(device) > 12 else "",
                    "total_packets": device[13] if len(device) > 13 else 0,
                    "data_size": device[14] if len(device) > 14 else 0,
                }
            else:
                return dict(device)
        except Exception as e:
            self.logger.debug(f"Failed to parse device: {e}")
            return None

    def _parse_alert(self, alert: Any) -> Dict[str, Any]:
        """Parse a Kismet alert."""
        if isinstance(alert, dict):
            return {
                "type": alert.get("kismet.alert.header", "unknown"),
                "text": alert.get("kismet.alert.text", ""),
                "severity": alert.get("kismet.alert.severity", 0),
                "timestamp": alert.get("kismet.alert.timestamp", 0),
                "source_mac": alert.get("kismet.alert.source_mac", ""),
                "dest_mac": alert.get("kismet.alert.dest_mac", ""),
            }
        return {"raw": str(alert)}

    def _encryption_breakdown(
        self, aps: List[Dict[str, Any]]
    ) -> Dict[str, int]:
        """Count APs by encryption type."""
        breakdown = {"WPA3": 0, "WPA2": 0, "WPA": 0, "WEP": 0, "Open": 0, "Unknown": 0}
        for ap in aps:
            enc = ap.get("encryption", 0)
            if isinstance(enc, int):
                # Kismet crypt bitmask interpretation
                if enc == 0:
                    breakdown["Open"] += 1
                elif enc & 0x200:
                    breakdown["WPA3"] += 1
                elif enc & 0x100:
                    breakdown["WPA2"] += 1
                elif enc & 0x80:
                    breakdown["WPA"] += 1
                elif enc & 0x10:
                    breakdown["WEP"] += 1
                else:
                    breakdown["Unknown"] += 1
            elif isinstance(enc, str):
                enc_upper = enc.upper()
                if "WPA3" in enc_upper:
                    breakdown["WPA3"] += 1
                elif "WPA2" in enc_upper:
                    breakdown["WPA2"] += 1
                elif "WPA" in enc_upper:
                    breakdown["WPA"] += 1
                elif "WEP" in enc_upper:
                    breakdown["WEP"] += 1
                elif "OPEN" in enc_upper or "NONE" in enc_upper:
                    breakdown["Open"] += 1
                else:
                    breakdown["Unknown"] += 1
        return breakdown

    def _channel_distribution(
        self, aps: List[Dict[str, Any]]
    ) -> Dict[str, int]:
        """Count APs per channel."""
        channels: Dict[str, int] = {}
        for ap in aps:
            ch = str(ap.get("channel", "unknown"))
            channels[ch] = channels.get(ch, 0) + 1
        return channels

    def get_status(self) -> Dict[str, Any]:
        """Get collector status."""
        base = self.get_base_status()
        base["api_url"] = self.api_url
        base["api_accessible"] = self.check_availability()
        return base


class KismetFallbackCollector(BaseCollector):
    """
    Fallback Kismet collector that works with log files
    when the REST API is not available.
    """

    def __init__(self, config: Dict[str, Any], workspace_dir: str):
        data_dir = config.get(
            "log_dir", os.path.join(workspace_dir, "data", "kismet")
        )
        super().__init__("kismet_fallback", config, data_dir)
        self.kismet_log_dir = "/var/log/kismet"

    def check_availability(self) -> bool:
        """Check if kismet binary exists."""
        return shutil.which("kismet") is not None

    def collect(self) -> Dict[str, Any]:
        """Collect from Kismet log files if available."""
        result = {
            "timestamp": datetime.now().isoformat(),
            "source": "kismet_logs",
            "access_points": [],
            "devices": [],
            "note": "Collected from log files (API unavailable)",
        }

        # Try to parse kismetdb files if they exist
        log_files = []
        for search_dir in [self.kismet_log_dir, self.data_dir]:
            if os.path.exists(search_dir):
                for f in os.listdir(search_dir):
                    if f.endswith(".kismet"):
                        log_files.append(os.path.join(search_dir, f))

        if log_files:
            latest = max(log_files, key=os.path.getmtime)
            result["log_file"] = latest
            result["note"] = f"Parsed from {latest}"

            # Try to extract data using kismetdb_dump_devices
            try:
                output = subprocess.run(
                    ["kismetdb_dump_devices", "--in", latest, "--json"],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                if output.returncode == 0 and output.stdout:
                    devices_raw = output.stdout.strip().split("\n")
                    for line in devices_raw[:100]:
                        try:
                            dev = json.loads(line)
                            result["devices"].append(dev)
                        except json.JSONDecodeError:
                            continue
            except (subprocess.TimeoutExpired, FileNotFoundError):
                pass

        return result

    def get_status(self) -> Dict[str, Any]:
        return self.get_base_status()
