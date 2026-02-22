"""
WirelessGuard AI - Main AI Agent
Central decision-making entity that orchestrates data collection,
analysis, and response using Google ADK patterns and local LLM.
"""

import json
import logging
import os
import time
import threading
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

from .memory import AgentMemory
from .prompts import PromptTemplates
from .tools import AGENT_TOOLS

logger = logging.getLogger("wirelessguard.agent")


class LLMInterface:
    """
    Interface to Google Gemini API via google-generativeai SDK.
    Uses gemini-2.0-flash for fast, accurate wireless security analysis.
    """

    def __init__(self, config: Dict[str, Any]):
        self.model_name = config.get("llm_model", "gemini-2.0-flash")
        self.temperature = config.get("temperature", 0.3)
        self.max_tokens = config.get("max_tokens", 2048)
        self.logger = logging.getLogger("wirelessguard.agent.llm")

        # Load API key from environment
        self.api_key = os.environ.get("GEMINI_API_KEY", "")
        self._client = None
        self._model = None

        if not self.api_key:
            self.logger.warning(
                "GEMINI_API_KEY not set. Set it in .env or environment."
            )
        else:
            self._init_client()

    @property
    def model(self) -> str:
        """Model name (used by agent status reporting)."""
        return self.model_name

    def _init_client(self):
        """Initialize the google-generativeai client."""
        try:
            from google import genai

            self._client = genai.Client(api_key=self.api_key)
            self.logger.info(f"Gemini client initialized for {self.model_name}")
        except Exception as e:
            self.logger.error(f"Failed to initialize Gemini client: {e}")
            self._client = None

    def is_available(self) -> bool:
        """Check if Gemini API is reachable and the model works."""
        if not self.api_key or not self._client:
            return False
        try:
            response = self._client.models.generate_content(
                model=self.model_name,
                contents="Reply with OK",
                config={"max_output_tokens": 5, "temperature": 0.0},
            )
            return response.text is not None
        except Exception as e:
            self.logger.warning(f"Gemini availability check failed: {e}")
            return False

    def generate(
        self,
        prompt: str,
        system_prompt: str = "",
        temperature: Optional[float] = None,
    ) -> str:
        """
        Generate a response from the LLM.

        Args:
            prompt: The user/analysis prompt
            system_prompt: System prompt for context
            temperature: Override temperature

        Returns:
            Generated text response
        """
        if not self._client:
            return "[LLM Error: Gemini client not initialized]"

        try:
            from google.genai import types

            config = types.GenerateContentConfig(
                temperature=temperature or self.temperature,
                max_output_tokens=self.max_tokens,
            )
            if system_prompt:
                config.system_instruction = system_prompt

            self.logger.debug(
                f"Sending prompt to {self.model_name} ({len(prompt)} chars)"
            )

            response = self._client.models.generate_content(
                model=self.model_name,
                contents=prompt,
                config=config,
            )

            response_text = response.text or ""
            token_count = getattr(
                getattr(response, 'usage_metadata', None),
                'total_token_count', '?'
            )
            self.logger.info(
                f"LLM response received ({len(response_text)} chars, "
                f"tokens: {token_count})"
            )
            return response_text

        except Exception as e:
            self.logger.error(f"LLM generation failed: {e}")
            return f"[LLM Error: {str(e)}]"

    def chat(
        self,
        messages: List[Dict[str, str]],
        temperature: Optional[float] = None,
    ) -> str:
        """
        Chat-style interaction with the LLM.

        Args:
            messages: List of message dicts with 'role' and 'content'
            temperature: Override temperature

        Returns:
            Assistant's response
        """
        if not self._client:
            return "[LLM Chat Error: Gemini client not initialized]"

        try:
            from google.genai import types

            # Separate system prompt from conversation
            system_prompt = None
            contents = []
            for msg in messages:
                role = msg.get("role", "user")
                text = msg.get("content", "")
                if role == "system":
                    system_prompt = text
                else:
                    gemini_role = "model" if role == "assistant" else "user"
                    contents.append(
                        types.Content(
                            role=gemini_role,
                            parts=[types.Part.from_text(text=text)],
                        )
                    )

            config = types.GenerateContentConfig(
                temperature=temperature or self.temperature,
                max_output_tokens=self.max_tokens,
            )
            if system_prompt:
                config.system_instruction = system_prompt

            response = self._client.models.generate_content(
                model=self.model_name,
                contents=contents,
                config=config,
            )

            return response.text or "[LLM Chat Error: Empty response]"

        except Exception as e:
            return f"[LLM Chat Error: {str(e)}]"


class WirelessGuardAgent:
    """
    Main AI Agent for wireless network monitoring.

    Follows Google ADK architecture patterns:
    - Tool interfaces for ingesting structured logs
    - Prompt templates for security reasoning
    - Memory for maintaining historical context
    - Decision rules for alert generation and reporting

    The agent:
    1. Receives preprocessed data from collectors
    2. Maintains context in memory
    3. Uses LLM for reasoning about security events
    4. Generates alerts and recommendations
    5. Provides dashboard-ready analysis
    """

    def __init__(self, config: Dict[str, Any], workspace_dir: str):
        self.config = config
        self.workspace_dir = workspace_dir
        self.logger = logging.getLogger("wirelessguard.agent")

        # Initialize LLM interface
        self.llm = LLMInterface(config.get("agent", {}))

        # Initialize memory
        data_dir = os.path.join(workspace_dir, "data")
        self.memory = AgentMemory(config.get("agent", {}), data_dir)

        # Register tools
        self.tools: Dict[str, Callable] = {}
        for tool in AGENT_TOOLS:
            self.tools[tool["name"]] = tool["function"]

        # Agent state
        self.cycle_count = 0
        self._lock = threading.Lock()  # Thread safety for shared state
        self.last_analysis: Optional[Dict[str, Any]] = None
        self.llm_available = False

        # Analysis results store
        self.analysis_history: List[Dict[str, Any]] = []

        self.logger.info("WirelessGuard AI Agent initialized")

    def initialize(self) -> bool:
        """Initialize the agent and check LLM availability."""
        self.logger.info("Initializing WirelessGuard AI Agent...")

        # Check LLM
        self.llm_available = self.llm.is_available()
        if self.llm_available:
            self.logger.info(f"LLM ready: {self.llm.model} via Gemini API")
        else:
            self.logger.warning(
                f"LLM ({self.llm.model}) not available. "
                "Agent will use rule-based analysis only."
            )

        return True

    def analyze(self, processed_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Main analysis method. Takes preprocessed monitoring data and
        produces an analysis with findings, risk assessment, and recommendations.

        Args:
            processed_data: Output from DataPreprocessor.process_all()

        Returns:
            Analysis result dict
        """
        self.cycle_count += 1
        start_time = time.time()

        self.logger.info(f"=== Analysis Cycle #{self.cycle_count} ===")

        analysis = {
            "cycle": self.cycle_count,
            "timestamp": datetime.now().isoformat(),
            "risk_level": "LOW",
            "llm_used": False,
            "findings": [],
            "ai_insights": "",
            "recommendations": [],
            "executive_summary": "",
            "raw_indicators": processed_data.get("security_indicators", {}),
            "_landscape": processed_data.get("network_landscape", {}),
            "_device_inventory": processed_data.get("device_inventory", {}),
            "_traffic": processed_data.get("traffic_analysis", {}),
            "analysis_duration": 0,
        }

        # Store event in memory
        self.memory.add_event(processed_data)

        # Update network knowledge
        self._update_network_knowledge(processed_data)

        # Step 1: Rule-based analysis (always runs)
        rule_findings = self._rule_based_analysis(processed_data)
        analysis["findings"].extend(rule_findings)

        # Step 2: LLM-powered analysis (if available)
        if self.llm_available:
            try:
                llm_analysis = self._llm_analysis(processed_data)
                analysis["ai_insights"] = llm_analysis
                analysis["llm_used"] = True
            except Exception as e:
                self.logger.error(f"LLM analysis failed: {e}")
                analysis["ai_insights"] = (
                    "LLM analysis unavailable. Using rule-based findings only."
                )
        else:
            analysis["ai_insights"] = self._generate_rule_based_insights(
                rule_findings, processed_data
            )

        # Step 3: Determine overall risk level
        analysis["risk_level"] = self._determine_risk_level(analysis["findings"])

        # Step 4: Generate recommendations
        analysis["recommendations"] = self._generate_recommendations(
            analysis["findings"]
        )

        # Step 5: Generate executive summary
        analysis["executive_summary"] = self._generate_executive_summary(analysis)

        # Track analysis duration
        analysis["analysis_duration"] = round(time.time() - start_time, 2)

        # Store result (thread-safe)
        with self._lock:
            self.last_analysis = analysis
            self.analysis_history.append({
                "cycle": self.cycle_count,
                "timestamp": analysis["timestamp"],
                "risk_level": analysis["risk_level"],
                "findings_count": len(analysis["findings"]),
                "llm_used": analysis["llm_used"],
            })
            # Keep only last 100 entries
            self.analysis_history = self.analysis_history[-100:]

        # Persist memory
        self.memory.persist()

        self.logger.info(
            f"Analysis #{self.cycle_count} complete: "
            f"Risk={analysis['risk_level']}, "
            f"Findings={len(analysis['findings'])}, "
            f"Duration={analysis['analysis_duration']}s"
        )

        return analysis

    def _rule_based_analysis(
        self, data: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """Perform rule-based analysis on the monitoring data."""
        findings = []
        indicators = data.get("security_indicators", {})

        # Import findings from preprocessor
        for issue in indicators.get("issues_found", []):
            findings.append({
                "id": f"PRE-{len(findings)+1}",
                "type": issue.get("type", "UNKNOWN"),
                "severity": issue.get("severity", "INFO"),
                "description": issue.get("detail", ""),
                "recommendation": issue.get("recommendation", ""),
                "source": "preprocessor",
                "timestamp": datetime.now().isoformat(),
            })

        # Check for deauth attacks using tool
        traffic = data.get("traffic_analysis", {})
        sec_events = traffic.get("security_events", {})
        deauth_count = sec_events.get("deauth_frames", 0)
        if deauth_count > 0:
            result = json.loads(
                self.tools["detect_deauth_attack"](deauth_count)
            )
            if result.get("attack_detected"):
                findings.append({
                    "id": f"DEAUTH-{len(findings)+1}",
                    "type": "DEAUTH_ATTACK",
                    "severity": result["severity"],
                    "description": result["analysis"],
                    "recommendation": "; ".join(
                        result.get("recommended_actions", [])
                    ),
                    "source": "deauth_detector",
                    "evidence": {
                        "deauth_count": deauth_count,
                        "rate": result["rate_per_second"],
                    },
                    "timestamp": datetime.now().isoformat(),
                })

        # Check for weak encryption using tool  
        landscape = data.get("network_landscape", {})
        aircrack_nets = landscape.get("aircrack_networks", [])
        for net in aircrack_nets:
            enc_score = net.get("encryption_score", {})
            if isinstance(enc_score, dict) and enc_score.get("score", 10) < 5:
                result = json.loads(
                    self.tools["check_encryption_strength"](json.dumps(net))
                )
                if result.get("vulnerable"):
                    findings.append({
                        "id": f"ENC-{len(findings)+1}",
                        "type": "WEAK_ENCRYPTION",
                        "severity": result.get("rating", "MEDIUM"),
                        "description": (
                            f"Network '{net.get('essid', 'Hidden')}' "
                            f"uses {net.get('privacy', '?')} encryption"
                        ),
                        "recommendation": result.get("recommendation", ""),
                        "source": "encryption_checker",
                        "evidence": {
                            "network": net.get("essid", ""),
                            "encryption": net.get("privacy", ""),
                            "score": result.get("score", 0),
                        },
                        "timestamp": datetime.now().isoformat(),
                    })

        # Check for rogue APs
        known_ssids = [
            n.get("ssid", "")
            for n in self.config.get("anomaly_detection", {}).get(
                "known_networks", []
            )
            if n.get("ssid")
        ]
        all_aps = aircrack_nets + landscape.get("kismet_aps", [])
        if all_aps and known_ssids:
            result = json.loads(
                self.tools["identify_rogue_ap"](known_ssids, all_aps)
            )
            for rogue in result.get("rogue_candidates", []):
                findings.append({
                    "id": f"ROGUE-{len(findings)+1}",
                    "type": "ROGUE_AP",
                    "severity": "MEDIUM",
                    "description": (
                        f"Unknown AP detected: '{rogue.get('ssid', '')}' "
                        f"({rogue.get('bssid', '')}) - {rogue.get('reason', '')}"
                    ),
                    "recommendation": "Verify if this AP is authorized.",
                    "source": "rogue_detector",
                    "timestamp": datetime.now().isoformat(),
                })

            for twin in result.get("evil_twin_suspects", []):
                findings.append({
                    "id": f"TWIN-{len(findings)+1}",
                    "type": "EVIL_TWIN",
                    "severity": "CRITICAL",
                    "description": twin.get("reason", "Evil twin detected"),
                    "recommendation": (
                        "Immediately investigate all APs broadcasting this SSID. "
                        "Compare with known infrastructure MACs."
                    ),
                    "source": "evil_twin_detector",
                    "evidence": {
                        "ssid": twin.get("ssid", ""),
                        "bssid_list": twin.get("bssid_list", []),
                    },
                    "timestamp": datetime.now().isoformat(),
                })

        # Check for new devices
        new_devices = self.memory.get_new_devices()
        if new_devices:
            findings.append({
                "id": f"NEW-{len(findings)+1}",
                "type": "NEW_DEVICES",
                "severity": "INFO",
                "description": f"{len(new_devices)} new device(s) detected on the network",
                "recommendation": "Review new devices for authorization.",
                "source": "device_tracker",
                "evidence": {
                    "count": len(new_devices),
                    "devices": [d.get("mac", "")[:11] + "XX:XX" for d in new_devices[:10]],
                },
                "timestamp": datetime.now().isoformat(),
            })

        return findings

    def _llm_analysis(self, data: Dict[str, Any]) -> str:
        """Use the LLM for deeper analysis of the monitoring data."""
        # Get context from memory
        context = self.memory.get_context_summary()

        # Get the analysis prompt from preprocessed data
        monitoring_data = data.get("ai_analysis_prompt", "")
        if not monitoring_data:
            monitoring_data = json.dumps(data.get("summary", {}), indent=2)

        # Build the full prompt
        prompt = PromptTemplates.get_analysis_prompt(
            monitoring_data=monitoring_data,
            context=context,
        )

        # Call LLM
        response = self.llm.generate(
            prompt=prompt,
            system_prompt=PromptTemplates.SYSTEM_PROMPT,
        )

        # Store observation
        if response and not response.startswith("[LLM Error"):
            self.memory.add_observation(
                f"Cycle #{self.cycle_count}: LLM analysis completed",
                category="analysis",
            )

        return response

    def analyze_anomaly(
        self, anomaly_type: str, anomaly_details: str
    ) -> str:
        """Analyze a specific anomaly using the LLM."""
        if not self.llm_available:
            return self._rule_based_anomaly_analysis(
                anomaly_type, anomaly_details
            )

        context = self.memory.get_context_summary()

        prompt = PromptTemplates.get_anomaly_prompt(
            anomaly_type=anomaly_type,
            anomaly_details=anomaly_details,
            context=context,
        )

        return self.llm.generate(
            prompt=prompt,
            system_prompt=PromptTemplates.SYSTEM_PROMPT,
        )

    def _rule_based_anomaly_analysis(
        self, anomaly_type: str, details: str
    ) -> str:
        """Fallback rule-based anomaly analysis when LLM is unavailable."""
        mitigation = json.loads(
            self.tools["get_mitigation_steps"](anomaly_type)
        )

        return (
            f"Anomaly Detected: {anomaly_type}\n"
            f"Details: {details}\n"
            f"Severity: {mitigation.get('severity', 'MEDIUM')}\n"
            f"Recommended Actions:\n"
            + "\n".join(
                f"  - {a}" for a in mitigation.get("immediate_actions", [])
            )
        )

    def _generate_rule_based_insights(
        self, findings: List[Dict], data: Dict
    ) -> str:
        """Generate insights without LLM using rule-based logic."""
        parts = []
        parts.append("=== Rule-Based Security Analysis ===")
        parts.append(
            f"(LLM unavailable - using automated rule engine)\n"
        )

        if not findings:
            parts.append(
                "No significant security issues detected in this cycle."
            )
            parts.append("Network appears to be operating normally.")
        else:
            critical = [f for f in findings if f["severity"] == "CRITICAL"]
            high = [f for f in findings if f["severity"] == "HIGH"]
            medium = [f for f in findings if f["severity"] == "MEDIUM"]

            if critical:
                parts.append(f"⚠ CRITICAL ISSUES ({len(critical)}):")
                for f in critical:
                    parts.append(f"  • {f['description']}")
                    parts.append(f"    Action: {f['recommendation']}")

            if high:
                parts.append(f"\n⚠ HIGH SEVERITY ISSUES ({len(high)}):")
                for f in high:
                    parts.append(f"  • {f['description']}")

            if medium:
                parts.append(f"\nMEDIUM SEVERITY ISSUES ({len(medium)}):")
                for f in medium:
                    parts.append(f"  • {f['description']}")

        # Add network stats
        landscape = data.get("network_landscape", {})
        traffic = data.get("traffic_analysis", {})
        parts.append(f"\nNetwork Stats:")
        parts.append(
            f"  APs: {len(landscape.get('aircrack_networks', []))}"
        )
        parts.append(
            f"  Packets: {traffic.get('total_packets', 'N/A')}"
        )

        return "\n".join(parts)

    def _update_network_knowledge(self, data: Dict[str, Any]):
        """Update the agent's knowledge of the network environment."""
        landscape = data.get("network_landscape", {})

        # Update known networks
        for net in landscape.get("aircrack_networks", []):
            ssid = net.get("essid", "")
            if ssid and ssid != "Hidden":
                self.memory.update_network(ssid, {
                    "bssid": net.get("bssid", ""),
                    "encryption": net.get("privacy", ""),
                    "channel": net.get("channel", ""),
                })

        # Update known devices from client list
        device_inv = data.get("device_inventory", {})
        for client in device_inv.get("client_associations", []):
            mac = client.get("client_mac", "")
            if mac:
                self.memory.update_device(mac, {
                    "connected_to": client.get("connected_to", ""),
                    "signal": client.get("signal", ""),
                })

        # Update baseline
        traffic = data.get("traffic_analysis", {})
        self.memory.update_baseline(
            device_count=len(device_inv.get("client_associations", [])),
            ap_count=len(landscape.get("aircrack_networks", [])),
            traffic_rate=traffic.get("packets_per_second", 0),
        )

    def _determine_risk_level(self, findings: List[Dict]) -> str:
        """Determine overall risk level from findings."""
        if any(f["severity"] == "CRITICAL" for f in findings):
            return "CRITICAL"
        if any(f["severity"] == "HIGH" for f in findings):
            return "HIGH"
        if any(f["severity"] == "MEDIUM" for f in findings):
            return "MEDIUM"
        if findings:
            return "LOW"
        return "NOMINAL"

    def _generate_recommendations(
        self, findings: List[Dict]
    ) -> List[Dict[str, str]]:
        """Generate actionable recommendations from findings."""
        recommendations = []
        seen_types = set()

        for finding in sorted(
            findings,
            key=lambda f: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(
                f.get("severity", "LOW"), 4
            ),
        ):
            ftype = finding["type"]
            if ftype in seen_types:
                continue
            seen_types.add(ftype)

            rec = {
                "priority": finding["severity"],
                "issue": finding["description"][:200],
                "action": finding.get("recommendation", "Investigate further"),
                "type": ftype,
            }
            recommendations.append(rec)

        return recommendations[:10]  # Top 10 recommendations

    def _generate_executive_summary(self, analysis: Dict[str, Any]) -> str:
        """Generate a brief executive summary."""
        risk = analysis["risk_level"]
        findings_count = len(analysis["findings"])
        critical = len([f for f in analysis["findings"] if f["severity"] == "CRITICAL"])
        high = len([f for f in analysis["findings"] if f["severity"] == "HIGH"])

        if risk == "NOMINAL":
            return (
                f"Network security status: NOMINAL. No issues detected in "
                f"monitoring cycle #{self.cycle_count}. All systems operating normally."
            )
        elif risk == "LOW":
            return (
                f"Network risk level: LOW. {findings_count} minor finding(s) detected. "
                f"No immediate action required."
            )
        elif risk == "MEDIUM":
            return (
                f"Network risk level: MEDIUM. {findings_count} issue(s) found. "
                f"Review recommended findings and apply suggested mitigations."
            )
        elif risk == "HIGH":
            return (
                f"⚠ Network risk level: HIGH. {high} high-severity issue(s) detected "
                f"out of {findings_count} total findings. Immediate review recommended."
            )
        else:
            return (
                f"🚨 CRITICAL ALERT: {critical} critical issue(s) detected! "
                f"{findings_count} total findings. Immediate action required. "
                f"Review critical findings and implement emergency mitigations."
            )

    def get_status(self) -> Dict[str, Any]:
        """Get agent status for dashboard (thread-safe)."""
        with self._lock:
            return {
                "agent_name": "WirelessGuard AI",
                "status": "active",
                "cycle_count": self.cycle_count,
                "llm_available": self.llm_available,
                "llm_model": self.llm.model,
                "memory_events": len(self.memory.short_term),
                "known_devices": len(
                    self.memory.long_term.get("known_devices", {})
                ),
                "known_networks": len(
                    self.memory.long_term.get("known_networks", {})
                ),
                "last_analysis_risk": (
                    self.last_analysis["risk_level"] if self.last_analysis else None
                ),
                "last_analysis_time": (
                    self.last_analysis["timestamp"] if self.last_analysis else None
                ),
                "baseline_observations": self.memory.baseline.get(
                    "observation_count", 0
                ),
            }

    def get_last_analysis(self) -> Optional[Dict[str, Any]]:
        """Get the most recent analysis result (thread-safe)."""
        with self._lock:
            return self.last_analysis

    def get_analysis_history(self) -> List[Dict[str, Any]]:
        """Get analysis history summary (thread-safe)."""
        with self._lock:
            return list(self.analysis_history)
