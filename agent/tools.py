"""
WirelessGuard AI - Agent Tools
Tool definitions for the AI agent, compatible with Google ADK patterns.
These tools allow the agent to interface with the monitoring system.
"""

import json
import logging
import os
from datetime import datetime
from typing import Any, Dict, List, Optional

logger = logging.getLogger("wirelessguard.agent.tools")


# ============================================================
# Tool Functions - These are called by the AI agent
# ============================================================

def analyze_network_data(data_summary: str) -> str:
    """
    Tool: Analyze preprocessed network monitoring data.

    Args:
        data_summary: JSON string or text summary of network monitoring data

    Returns:
        Structured analysis result
    """
    try:
        if isinstance(data_summary, str):
            try:
                data = json.loads(data_summary)
            except json.JSONDecodeError:
                data = {"raw_text": data_summary}
        else:
            data = data_summary

        analysis = {
            "tool": "analyze_network_data",
            "timestamp": datetime.now().isoformat(),
            "input_received": True,
            "data_sources": data.get("sources_active", []) if isinstance(data, dict) else [],
            "analysis_ready": True,
        }
        return json.dumps(analysis, indent=2)

    except Exception as e:
        return json.dumps({"error": str(e)})


def check_encryption_strength(network_info: str) -> str:
    """
    Tool: Evaluate the encryption strength of a wireless network.

    Args:
        network_info: JSON string with network details (privacy, cipher, auth)

    Returns:
        Encryption strength assessment
    """
    try:
        info = json.loads(network_info) if isinstance(network_info, str) else network_info

        privacy = info.get("privacy", "").upper()
        cipher = info.get("cipher", "").upper()
        auth = info.get("authentication", info.get("auth", "")).upper()

        assessment = {
            "network": info.get("essid", info.get("ssid", "Unknown")),
            "bssid": info.get("bssid", ""),
            "encryption": privacy,
            "cipher": cipher,
            "auth_type": auth,
        }

        if "OPN" in privacy or not privacy or privacy == "OPEN":
            assessment.update({
                "score": 0,
                "rating": "CRITICAL",
                "vulnerable": True,
                "recommendation": "This is an open network with no encryption. "
                                  "All traffic can be intercepted. Enable WPA3 or WPA2-PSK immediately.",
            })
        elif "WEP" in privacy:
            assessment.update({
                "score": 1,
                "rating": "CRITICAL",
                "vulnerable": True,
                "recommendation": "WEP encryption is broken and can be cracked in minutes. "
                                  "Upgrade to WPA2 or WPA3 immediately.",
            })
        elif "WPA2" in privacy or "WPA3" in privacy:
            if "TKIP" in cipher:
                assessment.update({
                    "score": 5,
                    "rating": "FAIR",
                    "vulnerable": False,
                    "recommendation": "Using TKIP cipher which is deprecated. "
                                      "Switch to CCMP/AES for better security.",
                })
            elif "MGT" in auth or "EAP" in auth:
                assessment.update({
                    "score": 9,
                    "rating": "EXCELLENT",
                    "vulnerable": False,
                    "recommendation": "Enterprise authentication provides strong security. "
                                      "Ensure RADIUS server is properly configured.",
                })
            else:
                assessment.update({
                    "score": 7,
                    "rating": "GOOD",
                    "vulnerable": False,
                    "recommendation": "WPA2/3-PSK with AES/CCMP is secure. "
                                      "Ensure strong passphrase (12+ chars).",
                })
        else:
            assessment.update({
                "score": 3,
                "rating": "UNKNOWN",
                "vulnerable": True,
                "recommendation": f"Unknown encryption type: {privacy}. Investigate.",
            })

        return json.dumps(assessment, indent=2)

    except Exception as e:
        return json.dumps({"error": str(e)})


def detect_deauth_attack(deauth_count: int, time_window: int = 60) -> str:
    """
    Tool: Assess whether deauthentication frame count indicates an attack.

    Args:
        deauth_count: Number of deauth frames detected
        time_window: Time window in seconds

    Returns:
        Deauth attack assessment
    """
    rate = deauth_count / max(time_window, 1)

    assessment = {
        "deauth_frames": deauth_count,
        "time_window_seconds": time_window,
        "rate_per_second": round(rate, 2),
    }

    if deauth_count == 0:
        assessment.update({
            "attack_detected": False,
            "severity": "NONE",
            "analysis": "No deauthentication frames detected. Normal operation.",
        })
    elif deauth_count <= 3:
        assessment.update({
            "attack_detected": False,
            "severity": "LOW",
            "analysis": "Minor deauth activity. Could be normal client disconnections.",
        })
    elif deauth_count <= 10:
        assessment.update({
            "attack_detected": True,
            "severity": "MEDIUM",
            "analysis": "Elevated deauth frames. Possible targeted deauthentication attack. "
                        "Monitor source MAC addresses.",
            "recommended_actions": [
                "Identify source MAC(s) sending deauth frames",
                "Check if legitimate AP is deauthenticating clients",
                "Enable 802.11w management frame protection if supported",
            ],
        })
    else:
        assessment.update({
            "attack_detected": True,
            "severity": "HIGH",
            "analysis": f"Deauth flood detected ({deauth_count} frames in {time_window}s). "
                        "Active deauthentication attack in progress.",
            "recommended_actions": [
                "IMMEDIATE: Identify and locate the attacker device",
                "Enable 802.11w Protected Management Frames",
                "Consider switching to 5GHz band if attack is on 2.4GHz",
                "Alert network administrators",
                "Document evidence for potential incident report",
            ],
        })

    return json.dumps(assessment, indent=2)


def identify_rogue_ap(
    known_ssids: List[str],
    detected_aps: List[Dict[str, Any]]
) -> str:
    """
    Tool: Identify potential rogue access points.

    Args:
        known_ssids: List of legitimate/known SSIDs
        detected_aps: List of detected access points

    Returns:
        Rogue AP assessment
    """
    known_set = set(known_ssids)
    rogue_candidates = []
    evil_twins = []

    # Group by SSID
    ssid_groups: Dict[str, List] = {}
    for ap in detected_aps:
        ssid = ap.get("essid", ap.get("ssid", "Hidden"))
        ssid_groups.setdefault(ssid, []).append(ap)

    # Check for unknown SSIDs
    for ap in detected_aps:
        ssid = ap.get("essid", ap.get("ssid", "Hidden"))
        if ssid and ssid not in known_set and ssid != "Hidden":
            privacy = ap.get("privacy", ap.get("encryption", "Unknown"))
            rogue_candidates.append({
                "ssid": ssid,
                "bssid": ap.get("bssid", ""),
                "encryption": privacy,
                "channel": ap.get("channel", ""),
                "signal": ap.get("power", ap.get("signal_dbm", "")),
                "risk": "MEDIUM",
                "reason": "Unknown SSID not in trusted network list",
            })

    # Check for evil twins (known SSID, different BSSID)
    for ssid, aps in ssid_groups.items():
        if ssid in known_set and len(aps) > 1:
            evil_twins.append({
                "ssid": ssid,
                "bssid_list": [ap.get("bssid", "") for ap in aps],
                "count": len(aps),
                "risk": "HIGH",
                "reason": f"Trusted SSID '{ssid}' seen from {len(aps)} different BSSIDs",
            })

    result = {
        "total_aps_scanned": len(detected_aps),
        "rogue_candidates": rogue_candidates,
        "evil_twin_suspects": evil_twins,
        "rogue_count": len(rogue_candidates),
        "evil_twin_count": len(evil_twins),
        "overall_risk": "HIGH" if evil_twins else ("MEDIUM" if rogue_candidates else "LOW"),
    }

    return json.dumps(result, indent=2)


def generate_security_report(
    findings: List[Dict[str, Any]],
    network_stats: Dict[str, Any],
    recommendations: List[str],
) -> str:
    """
    Tool: Generate a formatted security report.

    Args:
        findings: List of security findings
        network_stats: Network statistics
        recommendations: List of recommendations

    Returns:
        Formatted security report
    """
    report = {
        "report_type": "Wireless Network Security Assessment",
        "generated_at": datetime.now().isoformat(),
        "findings_count": len(findings),
        "findings_by_severity": {},
        "findings": findings,
        "network_statistics": network_stats,
        "recommendations": recommendations,
    }

    # Count by severity
    for f in findings:
        sev = f.get("severity", "UNKNOWN")
        report["findings_by_severity"][sev] = (
            report["findings_by_severity"].get(sev, 0) + 1
        )

    return json.dumps(report, indent=2)


def get_mitigation_steps(threat_type: str) -> str:
    """
    Tool: Get recommended mitigation steps for a specific threat type.

    Args:
        threat_type: Type of threat (deauth, evil_twin, weak_encryption, rogue_ap, etc.)

    Returns:
        Mitigation recommendations
    """
    mitigations = {
        "deauth_attack": {
            "threat": "Deauthentication Attack",
            "severity": "HIGH",
            "immediate_actions": [
                "Enable 802.11w Protected Management Frames (PMF)",
                "Identify source MAC address of deauth frames",
                "Consider physical location of attacker using signal strength",
                "Alert all connected users about potential disruption",
            ],
            "long_term_actions": [
                "Deploy Wireless Intrusion Prevention System (WIPS)",
                "Upgrade to WPA3-SAE which mandates PMF",
                "Implement MAC-based alerting rules",
                "Configure AP to ignore deauth from unknown sources",
            ],
        },
        "evil_twin": {
            "threat": "Evil Twin Access Point",
            "severity": "CRITICAL",
            "immediate_actions": [
                "Alert users to disconnect from the impersonated network",
                "Identify and physically locate the rogue AP",
                "Compare signal fingerprints of legitimate vs rogue AP",
                "Block the rogue AP's MAC address if possible",
            ],
            "long_term_actions": [
                "Implement 802.1X/Enterprise authentication",
                "Deploy server certificate verification",
                "Use Wireless IDS/IPS for continuous monitoring",
                "Educate users about verifying network certificates",
            ],
        },
        "weak_encryption": {
            "threat": "Weak or No Encryption",
            "severity": "HIGH",
            "immediate_actions": [
                "Identify all networks using WEP, WPA-TKIP, or no encryption",
                "Upgrade to WPA2-AES or WPA3 immediately",
                "Change all access point passwords",
                "Notify users about the vulnerability",
            ],
            "long_term_actions": [
                "Implement network security policy requiring WPA2/3",
                "Regular encryption audits",
                "Deploy 802.1X for enterprise environments",
                "Use strong, unique passphrases (16+ characters)",
            ],
        },
        "rogue_ap": {
            "threat": "Rogue Access Point",
            "severity": "MEDIUM",
            "immediate_actions": [
                "Identify the unauthorized AP",
                "Determine if it's a personal hotspot or malicious",
                "Disconnect and remove if unauthorized",
                "Scan for any connected clients",
            ],
            "long_term_actions": [
                "Implement NAC (Network Access Control)",
                "Regular wireless scans for unauthorized APs",
                "Policy enforcement for personal hotspots",
                "Deploy WIPS for automatic rogue AP detection",
            ],
        },
        "unusual_traffic": {
            "threat": "Unusual Network Traffic",
            "severity": "MEDIUM",
            "immediate_actions": [
                "Identify source and destination of unusual traffic",
                "Check for data exfiltration patterns",
                "Monitor bandwidth consumption",
                "Isolate suspicious endpoints if necessary",
            ],
            "long_term_actions": [
                "Deploy network traffic analysis tools",
                "Implement traffic baseline monitoring",
                "Use network segmentation (VLANs)",
                "Configure bandwidth policies",
            ],
        },
    }

    threat_key = threat_type.lower().replace(" ", "_").replace("-", "_")
    if threat_key in mitigations:
        return json.dumps(mitigations[threat_key], indent=2)
    else:
        return json.dumps({
            "threat": threat_type,
            "note": "No specific mitigation template available.",
            "general_recommendations": [
                "Investigate the threat further",
                "Document all evidence",
                "Consult security team",
                "Review network access logs",
                "Update security policies as needed",
            ],
        }, indent=2)


# ============================================================
# Tool Registry for Agent Framework
# ============================================================

AGENT_TOOLS = [
    {
        "name": "analyze_network_data",
        "description": "Analyze preprocessed wireless network monitoring data",
        "function": analyze_network_data,
        "parameters": {
            "type": "object",
            "properties": {
                "data_summary": {
                    "type": "string",
                    "description": "JSON or text summary of network monitoring data",
                }
            },
            "required": ["data_summary"],
        },
    },
    {
        "name": "check_encryption_strength",
        "description": "Evaluate the encryption strength and security of a wireless network",
        "function": check_encryption_strength,
        "parameters": {
            "type": "object",
            "properties": {
                "network_info": {
                    "type": "string",
                    "description": "JSON with network details: privacy, cipher, auth, essid, bssid",
                }
            },
            "required": ["network_info"],
        },
    },
    {
        "name": "detect_deauth_attack",
        "description": "Assess deauthentication attack likelihood from frame counts",
        "function": detect_deauth_attack,
        "parameters": {
            "type": "object",
            "properties": {
                "deauth_count": {
                    "type": "integer",
                    "description": "Number of deauth frames detected",
                },
                "time_window": {
                    "type": "integer",
                    "description": "Time window in seconds",
                    "default": 60,
                },
            },
            "required": ["deauth_count"],
        },
    },
    {
        "name": "identify_rogue_ap",
        "description": "Identify potential rogue or evil twin access points",
        "function": identify_rogue_ap,
        "parameters": {
            "type": "object",
            "properties": {
                "known_ssids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "List of known/trusted SSIDs",
                },
                "detected_aps": {
                    "type": "array",
                    "description": "List of detected AP objects",
                },
            },
            "required": ["known_ssids", "detected_aps"],
        },
    },
    {
        "name": "generate_security_report",
        "description": "Generate a structured security report from findings",
        "function": generate_security_report,
        "parameters": {
            "type": "object",
            "properties": {
                "findings": {"type": "array", "description": "Security findings"},
                "network_stats": {"type": "object", "description": "Network statistics"},
                "recommendations": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Security recommendations",
                },
            },
            "required": ["findings", "network_stats", "recommendations"],
        },
    },
    {
        "name": "get_mitigation_steps",
        "description": "Get recommended mitigation steps for a specific threat type",
        "function": get_mitigation_steps,
        "parameters": {
            "type": "object",
            "properties": {
                "threat_type": {
                    "type": "string",
                    "description": "Type of threat: deauth_attack, evil_twin, weak_encryption, rogue_ap, unusual_traffic",
                }
            },
            "required": ["threat_type"],
        },
    },
]
