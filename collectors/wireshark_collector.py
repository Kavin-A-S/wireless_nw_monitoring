"""
WirelessGuard AI - Wireshark/TShark Collector
Captures and analyzes network packets using TShark (command-line Wireshark).
Provides: protocol statistics, traffic patterns, packet summaries.
"""

import csv
import io
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
from datetime import datetime
from typing import Any, Dict, List, Optional

from .base import BaseCollector


class WiresharkCollector(BaseCollector):
    """
    Wireshark/TShark data collector.
    Uses tshark CLI to capture and analyze:
    - Packet counts by protocol
    - Traffic volume and patterns
    - EAPOL (authentication) frames
    - Deauthentication frames
    - DNS queries
    - Beacon frame analysis
    - Suspicious traffic patterns
    """

    def __init__(self, config: Dict[str, Any], workspace_dir: str):
        data_dir = config.get(
            "output_dir", os.path.join(workspace_dir, "data", "wireshark")
        )
        super().__init__("wireshark", config, data_dir)

        self.interface = config.get("capture_interface", "wlan0mon")
        self.capture_duration = config.get("capture_duration", 10)
        self.max_packets = config.get("max_packets", 1000)
        self.display_filter = config.get("display_filter", "")
        self.protocols_of_interest = config.get(
            "protocols_of_interest",
            ["eapol", "deauth", "beacon", "probe", "dns", "http", "arp"],
        )

    def check_availability(self) -> bool:
        """Check if tshark is installed and accessible."""
        return shutil.which("tshark") is not None

    def _run_tshark(
        self,
        args: List[str],
        timeout: int = 30,
        capture: bool = False,
    ) -> Optional[str]:
        """Run a tshark command and return output."""
        cmd = ["tshark"] + args
        self.logger.debug(f"Running: {' '.join(cmd)}")

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
            )

            if result.returncode != 0 and result.stderr:
                # Filter out common non-error messages
                errors = [
                    l
                    for l in result.stderr.split("\n")
                    if l.strip()
                    and "Capturing on" not in l
                    and "packets captured" not in l
                ]
                if errors:
                    self.logger.warning(f"tshark warnings: {'; '.join(errors[:3])}")

            return result.stdout

        except subprocess.TimeoutExpired:
            self.logger.warning("tshark capture timed out")
            return None
        except FileNotFoundError:
            self.logger.error("tshark not found")
            return None

    def capture_packets(self) -> Optional[str]:
        """
        Capture live packets and save to a temporary pcap file.
        Returns path to the pcap file.
        """
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        # Use /tmp for pcap writes to avoid issues with spaces in workspace path
        pcap_path = os.path.join("/tmp", f"wirelessguard_capture_{timestamp}.pcap")

        args = [
            "-i", self.interface,
            "-a", f"duration:{self.capture_duration}",
            "-c", str(self.max_packets),
            "-w", pcap_path,
        ]

        if self.display_filter:
            args.extend(["-f", self.display_filter])

        output = self._run_tshark(
            args, timeout=self.capture_duration + 15, capture=True
        )

        if os.path.exists(pcap_path) and os.path.getsize(pcap_path) > 0:
            self.logger.info(f"Captured packets saved to {pcap_path}")
            return pcap_path
        else:
            self.logger.warning("No packets captured or pcap file is empty")
            # Clean up empty file
            if os.path.exists(pcap_path):
                os.remove(pcap_path)
            return None

    def get_protocol_stats(self, pcap_file: Optional[str] = None) -> Dict[str, int]:
        """Get protocol hierarchy statistics."""
        args = ["-q", "-z", "io,phs"]
        if pcap_file:
            args.extend(["-r", pcap_file])
        else:
            args.extend([
                "-i", self.interface,
                "-a", f"duration:{self.capture_duration}",
            ])

        output = self._run_tshark(args, timeout=self.capture_duration + 15)
        if not output:
            return {}

        protocols = {}
        for line in output.split("\n"):
            line = line.strip()
            if not line or line.startswith("=") or line.startswith("Protocol"):
                continue
            # Parse protocol hierarchy output
            match = re.match(r'\s*(\S+)\s+.*?(\d+)\s+\d+', line)
            if match:
                proto_name = match.group(1).strip()
                frame_count = int(match.group(2))
                protocols[proto_name] = frame_count

        return protocols

    def get_packet_summary(
        self, pcap_file: Optional[str] = None, max_packets: int = 200
    ) -> List[Dict[str, str]]:
        """Get a summary of captured packets."""
        args = [
            "-T", "fields",
            "-e", "frame.number",
            "-e", "frame.time_relative",
            "-e", "frame.len",
            "-e", "wlan.sa",
            "-e", "wlan.da",
            "-e", "wlan.fc.type_subtype",
            "-e", "ip.src",
            "-e", "ip.dst",
            "-e", "tcp.port",
            "-e", "udp.port",
            "-e", "_ws.col.Protocol",
            "-e", "_ws.col.Info",
            "-E", "separator=|",
            "-E", "header=y",
            "-c", str(max_packets),
        ]

        if pcap_file:
            args.extend(["-r", pcap_file])
        else:
            args.extend([
                "-i", self.interface,
                "-a", f"duration:{min(self.capture_duration, 5)}",
            ])

        output = self._run_tshark(args, timeout=self.capture_duration + 10)
        if not output:
            return []

        packets = []
        lines = output.strip().split("\n")
        if len(lines) < 2:
            return []

        headers = lines[0].split("|")
        for line in lines[1:]:
            fields = line.split("|")
            if len(fields) == len(headers):
                pkt = dict(zip(headers, fields))
                packets.append(pkt)

        return packets

    def count_deauth_frames(self, pcap_file: Optional[str] = None) -> int:
        """Count deauthentication frames (potential attack indicator)."""
        args = ["-Y", "wlan.fc.type_subtype == 0x0c", "-T", "fields", "-e", "frame.number"]

        if pcap_file:
            args.extend(["-r", pcap_file])
        else:
            args.extend([
                "-i", self.interface,
                "-a", f"duration:{self.capture_duration}",
            ])

        output = self._run_tshark(args, timeout=self.capture_duration + 10)
        if not output:
            return 0

        return len([l for l in output.strip().split("\n") if l.strip()])

    def count_eapol_frames(self, pcap_file: Optional[str] = None) -> int:
        """Count EAPOL (authentication) frames."""
        args = ["-Y", "eapol", "-T", "fields", "-e", "frame.number"]

        if pcap_file:
            args.extend(["-r", pcap_file])
        else:
            args.extend([
                "-i", self.interface,
                "-a", f"duration:{self.capture_duration}",
            ])

        output = self._run_tshark(args, timeout=self.capture_duration + 10)
        if not output:
            return 0

        return len([l for l in output.strip().split("\n") if l.strip()])

    def get_beacon_info(self, pcap_file: Optional[str] = None) -> List[Dict[str, str]]:
        """Extract beacon frame information (SSIDs, BSSIDs)."""
        args = [
            "-Y", "wlan.fc.type_subtype == 0x08",
            "-T", "fields",
            "-e", "wlan.sa",
            "-e", "wlan.ssid",
            "-e", "wlan_radio.channel",
            "-e", "wlan_radio.signal_dbm",
            "-e", "wlan.fixed.capabilities.privacy",
            "-E", "separator=|",
            "-E", "header=y",
        ]

        if pcap_file:
            args.extend(["-r", pcap_file])
        else:
            args.extend([
                "-i", self.interface,
                "-a", f"duration:{self.capture_duration}",
                "-c", "500",
            ])

        output = self._run_tshark(args, timeout=self.capture_duration + 10)
        if not output:
            return []

        beacons = []
        lines = output.strip().split("\n")

        for line in lines[1:]:  # Skip header
            fields = line.split("|")
            if len(fields) >= 2:
                bssid = fields[0].strip()
                if bssid:
                    beacons.append({
                        "bssid": bssid,
                        "ssid": fields[1].strip() if len(fields) > 1 else "",
                        "channel": fields[2].strip() if len(fields) > 2 else "",
                        "signal_dbm": fields[3].strip() if len(fields) > 3 else "",
                        "privacy": fields[4].strip() if len(fields) > 4 else "",
                    })

        return beacons

    def get_dns_queries(self, pcap_file: Optional[str] = None) -> List[Dict[str, str]]:
        """Extract DNS queries from capture."""
        args = [
            "-Y", "dns.qry.name",
            "-T", "fields",
            "-e", "ip.src",
            "-e", "dns.qry.name",
            "-e", "dns.qry.type",
            "-e", "dns.a",
            "-E", "separator=|",
            "-c", "200",
        ]

        if pcap_file:
            args.extend(["-r", pcap_file])
        else:
            args.extend([
                "-i", self.interface,
                "-a", f"duration:{self.capture_duration}",
            ])

        output = self._run_tshark(args, timeout=self.capture_duration + 10)
        if not output:
            return []

        queries = []
        for line in output.strip().split("\n"):
            fields = line.split("|")
            if len(fields) >= 2:
                queries.append({
                    "source_ip": fields[0].strip(),
                    "query": fields[1].strip(),
                    "type": fields[2].strip() if len(fields) > 2 else "",
                    "answer": fields[3].strip() if len(fields) > 3 else "",
                })

        return queries

    def get_conversation_stats(
        self, pcap_file: Optional[str] = None
    ) -> Dict[str, Any]:
        """Get network conversation statistics."""
        stats = {"ethernet": [], "ip": [], "tcp": [], "udp": []}

        for conv_type in ["eth", "ip", "tcp", "udp"]:
            args = ["-q", "-z", f"conv,{conv_type}"]
            if pcap_file:
                args.extend(["-r", pcap_file])
            else:
                args.extend([
                    "-i", self.interface,
                    "-a", f"duration:{self.capture_duration}",
                ])

            output = self._run_tshark(args, timeout=self.capture_duration + 15)
            if output:
                convs = self._parse_conversation_output(output)
                key = "ethernet" if conv_type == "eth" else conv_type
                stats[key] = convs

        return stats

    def _parse_conversation_output(self, output: str) -> List[Dict[str, Any]]:
        """Parse tshark conversation statistics output."""
        conversations = []
        in_data = False

        for line in output.split("\n"):
            line = line.strip()
            if not line:
                continue
            if line.startswith("="):
                in_data = True
                continue
            if not in_data or line.startswith("Filter"):
                continue

            # Try to parse conversation line
            parts = re.split(r'\s{2,}', line)
            if len(parts) >= 5:
                conversations.append({
                    "endpoint_a": parts[0],
                    "endpoint_b": parts[1] if len(parts) > 1 else "",
                    "frames_a_to_b": parts[2] if len(parts) > 2 else "0",
                    "frames_b_to_a": parts[3] if len(parts) > 3 else "0",
                    "total_frames": parts[4] if len(parts) > 4 else "0",
                })

        return conversations[:20]  # Limit to top 20

    def collect(self) -> Dict[str, Any]:
        """
        Main collection method.
        Captures packets and generates comprehensive traffic analysis.
        """
        collection = {
            "timestamp": datetime.now().isoformat(),
            "source": "wireshark",
            "interface": self.interface,
            "capture_duration": self.capture_duration,
            "capture_file": None,
            "protocol_stats": {},
            "packet_summary": [],
            "deauth_count": 0,
            "eapol_count": 0,
            "beacons": [],
            "dns_queries": [],
            "conversations": {},
            "summary": {},
        }

        # Capture packets to pcap file
        pcap_file = self.capture_packets()
        collection["capture_file"] = pcap_file

        if pcap_file:
            # Analyze the captured pcap file
            collection["protocol_stats"] = self.get_protocol_stats(pcap_file)
            collection["packet_summary"] = self.get_packet_summary(
                pcap_file, max_packets=100
            )
            collection["deauth_count"] = self.count_deauth_frames(pcap_file)
            collection["eapol_count"] = self.count_eapol_frames(pcap_file)
            collection["beacons"] = self.get_beacon_info(pcap_file)
            collection["dns_queries"] = self.get_dns_queries(pcap_file)
            collection["conversations"] = self.get_conversation_stats(pcap_file)

            # Clean up pcap file to save space (keep last 5)
            self._cleanup_old_pcaps(keep=5)
        else:
            self.logger.warning(
                "No pcap captured; attempting live analysis..."
            )
            # Try live capture for basic stats
            collection["protocol_stats"] = self.get_protocol_stats()
            collection["deauth_count"] = self.count_deauth_frames()

        # Generate summary
        total_packets = sum(collection["protocol_stats"].values()) if collection["protocol_stats"] else 0
        collection["summary"] = {
            "total_packets": total_packets,
            "protocols_detected": list(collection["protocol_stats"].keys()),
            "deauth_frames": collection["deauth_count"],
            "eapol_frames": collection["eapol_count"],
            "unique_beacons": len(collection["beacons"]),
            "dns_query_count": len(collection["dns_queries"]),
            "unique_dns_domains": len(
                set(q.get("query", "") for q in collection["dns_queries"])
            ),
        }

        return collection

    def _cleanup_old_pcaps(self, keep: int = 5):
        """Remove old pcap files, keeping only the most recent ones."""
        pcap_files = sorted(
            [
                os.path.join(self.data_dir, f)
                for f in os.listdir(self.data_dir)
                if f.endswith(".pcap")
            ],
            key=os.path.getmtime,
            reverse=True,
        )

        for old_file in pcap_files[keep:]:
            try:
                os.remove(old_file)
                self.logger.debug(f"Removed old pcap: {old_file}")
            except OSError:
                pass

    def get_status(self) -> Dict[str, Any]:
        """Get collector status."""
        base = self.get_base_status()
        base["interface"] = self.interface
        base["capture_duration"] = self.capture_duration
        return base
