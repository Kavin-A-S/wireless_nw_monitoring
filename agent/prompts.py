"""
WirelessGuard AI - Prompt Templates
System prompts and reasoning templates for the AI agent.
"""

from typing import Any, Dict, Optional


class PromptTemplates:
    """
    Centralized prompt templates for the WirelessGuard AI agent.
    These templates guide the LLM's reasoning about network security events.
    """

    SYSTEM_PROMPT = """You are WirelessGuard AI, an expert wireless network security analyst agent. 
You are deployed in a college computer laboratory environment to monitor Wi-Fi network security.

Your role:
- Analyze wireless network monitoring data from Kismet, Wireshark/TShark, and Aircrack-ng
- Identify security threats, anomalies, and vulnerabilities
- Provide clear, actionable security insights
- Prioritize findings by severity (CRITICAL, HIGH, MEDIUM, LOW, INFO)
- Suggest specific mitigation steps for each issue found

Your analysis principles:
1. ALWAYS prioritize detection of active attacks (deauth floods, evil twins, rogue APs)
2. Flag any networks using weak or no encryption (WEP, Open)
3. Note new or unknown devices appearing on the network
4. Identify unusual traffic patterns or protocol anomalies
5. Correlate findings across multiple data sources for higher confidence
6. Consider the academic lab environment context

Output format:
- Start with an overall risk assessment (CRITICAL/HIGH/MEDIUM/LOW)
- List findings in order of severity
- For each finding, provide: type, severity, evidence, and recommended action
- End with a brief summary and top priority actions

IMPORTANT: Be concise and actionable. Avoid lengthy explanations. 
Focus on security-relevant findings only. Do not speculate without evidence."""

    ANALYSIS_PROMPT = """Analyze the following wireless network monitoring data and provide a security assessment.

=== HISTORICAL CONTEXT ===
{context}

=== CURRENT MONITORING DATA ===
{monitoring_data}

Based on the above data, provide:
1. **Overall Risk Level** (CRITICAL/HIGH/MEDIUM/LOW)
2. **Key Findings** - List each security-relevant finding with severity
3. **Threat Assessment** - Any active threats detected?
4. **Recommendations** - Top 3-5 actionable steps
5. **Trend Analysis** - Any changes compared to historical baseline?

Respond in a structured format suitable for a security dashboard."""

    ANOMALY_ANALYSIS_PROMPT = """An anomaly has been detected in the wireless network. Analyze and assess:

Anomaly Type: {anomaly_type}
Details: {anomaly_details}

Historical Context:
{context}

Current Network State:
{network_state}

Provide:
1. Severity assessment (CRITICAL/HIGH/MEDIUM/LOW)
2. Likely cause analysis
3. Risk to the network
4. Immediate recommended actions
5. Whether this should trigger an alert"""

    SUMMARY_PROMPT = """Generate a brief security summary for the monitoring dashboard.

Current findings:
{findings}

Network statistics:
{statistics}

Active alerts:
{alerts}

Provide a 2-3 sentence executive summary suitable for displaying on a monitoring dashboard.
Include the overall risk level and any immediate action items."""

    INCIDENT_RESPONSE_PROMPT = """A potential security incident has been identified:

Incident Type: {incident_type}
Evidence: {evidence}
Affected Systems: {affected}
Timeline: {timeline}

As a wireless security analyst, provide:
1. Incident classification and severity
2. Immediate containment recommendations
3. Investigation steps to confirm the incident
4. Long-term remediation suggestions
5. Lessons learned and prevention measures"""

    TREND_ANALYSIS_PROMPT = """Analyze the following trend data from the wireless network monitoring:

Time Period: {time_period}
Data Points: {data_points}

Previous Baseline:
{baseline}

Identify:
1. Any significant deviations from baseline
2. Emerging patterns or trends
3. Potential future security concerns
4. Recommendations for baseline updates"""

    @classmethod
    def get_analysis_prompt(
        cls,
        monitoring_data: str,
        context: str = "No historical context available.",
    ) -> str:
        """Build the main analysis prompt."""
        return cls.ANALYSIS_PROMPT.format(
            monitoring_data=monitoring_data,
            context=context,
        )

    @classmethod
    def get_anomaly_prompt(
        cls,
        anomaly_type: str,
        anomaly_details: str,
        context: str = "",
        network_state: str = "",
    ) -> str:
        """Build the anomaly analysis prompt."""
        return cls.ANOMALY_ANALYSIS_PROMPT.format(
            anomaly_type=anomaly_type,
            anomaly_details=anomaly_details,
            context=context or "No historical context.",
            network_state=network_state or "Network state unavailable.",
        )

    @classmethod
    def get_summary_prompt(
        cls,
        findings: str,
        statistics: str,
        alerts: str,
    ) -> str:
        """Build the dashboard summary prompt."""
        return cls.SUMMARY_PROMPT.format(
            findings=findings,
            statistics=statistics,
            alerts=alerts,
        )

    @classmethod
    def get_incident_prompt(
        cls,
        incident_type: str,
        evidence: str,
        affected: str = "Unknown",
        timeline: str = "Current",
    ) -> str:
        """Build the incident response prompt."""
        return cls.INCIDENT_RESPONSE_PROMPT.format(
            incident_type=incident_type,
            evidence=evidence,
            affected=affected,
            timeline=timeline,
        )

    @classmethod
    def get_trend_prompt(
        cls,
        time_period: str,
        data_points: str,
        baseline: str = "No baseline established.",
    ) -> str:
        """Build the trend analysis prompt."""
        return cls.TREND_ANALYSIS_PROMPT.format(
            time_period=time_period,
            data_points=data_points,
            baseline=baseline,
        )
