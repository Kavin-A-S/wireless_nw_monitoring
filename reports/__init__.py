"""
WirelessGuard AI - Professional PDF Security Report Generator
Generates a comprehensive penetration-test-style wireless security report.
"""

import io
import json
import logging
import os
from datetime import datetime
from typing import Any, Dict, List, Optional

logger = logging.getLogger("wirelessguard.report")

# We use reportlab for pure-Python PDF generation (no system deps)
try:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT, TA_JUSTIFY
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import inch, mm
    from reportlab.platypus import (
        BaseDocTemplate,
        Frame,
        Image,
        NextPageTemplate,
        PageBreak,
        PageTemplate,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False
    logger.warning("reportlab not installed — PDF reports unavailable. Run: pip install reportlab")


# ------------------------------------------------------------------ #
# Color palette (matching dashboard dark theme accents)
# ------------------------------------------------------------------ #
CLR_PRIMARY = colors.HexColor("#3b82f6")
CLR_DARK = colors.HexColor("#0f1520")
CLR_SURFACE = colors.HexColor("#151d2b")
CLR_BORDER = colors.HexColor("#253347")
CLR_TEXT = colors.HexColor("#1a1a2e")
CLR_MUTED = colors.HexColor("#5a6a80")
CLR_GREEN = colors.HexColor("#10b981")
CLR_YELLOW = colors.HexColor("#eab308")
CLR_ORANGE = colors.HexColor("#f97316")
CLR_RED = colors.HexColor("#ef4444")
CLR_CYAN = colors.HexColor("#06b6d4")
CLR_WHITE = colors.white
CLR_LIGHTGRAY = colors.HexColor("#f1f5f9")
CLR_HEADER_BG = colors.HexColor("#1e3a5f")

SEVERITY_COLORS = {
    "CRITICAL": CLR_RED,
    "HIGH": CLR_ORANGE,
    "MEDIUM": CLR_YELLOW,
    "LOW": CLR_PRIMARY,
    "INFO": CLR_GREEN,
}


def _get_styles():
    """Create custom paragraph styles for the report."""
    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="CoverTitle",
        fontName="Helvetica-Bold",
        fontSize=28,
        leading=34,
        textColor=CLR_WHITE,
        alignment=TA_CENTER,
    ))
    styles.add(ParagraphStyle(
        name="CoverSub",
        fontName="Helvetica",
        fontSize=14,
        leading=20,
        textColor=colors.HexColor("#94a3b8"),
        alignment=TA_CENTER,
    ))
    styles.add(ParagraphStyle(
        name="SectionTitle",
        fontName="Helvetica-Bold",
        fontSize=16,
        leading=22,
        textColor=CLR_PRIMARY,
        spaceBefore=18,
        spaceAfter=8,
        borderWidth=0,
        borderColor=CLR_PRIMARY,
        borderPadding=4,
    ))
    styles.add(ParagraphStyle(
        name="SubSection",
        fontName="Helvetica-Bold",
        fontSize=12,
        leading=16,
        textColor=CLR_TEXT,
        spaceBefore=12,
        spaceAfter=4,
    ))
    styles.add(ParagraphStyle(
        name="BodyText2",
        fontName="Helvetica",
        fontSize=9,
        leading=13,
        textColor=CLR_TEXT,
        alignment=TA_JUSTIFY,
    ))
    styles.add(ParagraphStyle(
        name="SmallMuted",
        fontName="Helvetica",
        fontSize=7,
        leading=10,
        textColor=CLR_MUTED,
    ))
    styles.add(ParagraphStyle(
        name="TableHeader",
        fontName="Helvetica-Bold",
        fontSize=8,
        leading=10,
        textColor=CLR_WHITE,
    ))
    styles.add(ParagraphStyle(
        name="TableCell",
        fontName="Helvetica",
        fontSize=7.5,
        leading=10,
        textColor=CLR_TEXT,
    ))
    styles.add(ParagraphStyle(
        name="StatValue",
        fontName="Helvetica-Bold",
        fontSize=20,
        leading=24,
        textColor=CLR_PRIMARY,
        alignment=TA_CENTER,
    ))
    styles.add(ParagraphStyle(
        name="StatLabel",
        fontName="Helvetica",
        fontSize=8,
        leading=10,
        textColor=CLR_MUTED,
        alignment=TA_CENTER,
    ))

    return styles


class ReportGenerator:
    """Generate a professional PDF security report."""

    def __init__(self, db):
        self.db = db

    @staticmethod
    def is_available() -> bool:
        return REPORTLAB_AVAILABLE

    def generate(self, output_path: Optional[str] = None) -> Optional[str]:
        """
        Generate the full PDF report.
        Returns the file path of the generated PDF, or None on failure.
        """
        if not REPORTLAB_AVAILABLE:
            logger.error("reportlab not installed")
            return None

        if output_path is None:
            os.makedirs("data/reports", exist_ok=True)
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = f"data/reports/WirelessGuard_Report_{ts}.pdf"

        try:
            # Gather all data
            stats = self.db.get_total_stats()
            cycles = self.db.get_cycle_history(500)
            severity = self.db.get_severity_over_time(500)
            top_devices = self.db.get_top_devices(30)
            alerts_hist = self.db.get_alert_history(200)
            sessions = self.db.get_session_summaries()
            encryption = self.db.get_encryption_over_time(500)
            risk_tl = self.db.get_risk_timeline(500)
            finding_types = self.db.get_finding_type_trend(500)
            action_stats = self.db.get_action_stats()
            action_history = self.db.get_action_history(100)
            db_info = self.db.get_db_info()

            # Build the PDF
            doc = SimpleDocTemplate(
                output_path,
                pagesize=A4,
                topMargin=20 * mm,
                bottomMargin=20 * mm,
                leftMargin=18 * mm,
                rightMargin=18 * mm,
                title="WirelessGuard AI Security Report",
                author="WirelessGuard AI Framework",
            )

            styles = _get_styles()
            story = []

            # 1. Cover page
            story += self._build_cover(styles, stats, db_info)
            story.append(PageBreak())

            # 2. Table of Contents
            story += self._build_toc(styles)
            story.append(PageBreak())

            # 3. Executive Summary
            story += self._build_executive_summary(styles, stats, sessions, action_stats)
            story.append(PageBreak())

            # 4. Risk Assessment
            story += self._build_risk_section(styles, stats, risk_tl)

            # 5. Findings Summary
            story += self._build_findings_section(styles, stats, finding_types)

            # 6. Device Inventory
            story += self._build_device_section(styles, stats, top_devices)

            # 7. Encryption Analysis
            story += self._build_encryption_section(styles, stats, encryption)

            # 8. Alerts Analysis
            story += self._build_alerts_section(styles, alerts_hist)

            # 9. Response Actions
            story += self._build_actions_section(styles, action_stats, action_history)

            # 10. Session History
            story += self._build_session_section(styles, sessions)

            # 11. Recommendations
            story += self._build_recommendations(styles, stats, top_devices)

            # Build PDF
            doc.build(story, onFirstPage=self._page_header_footer,
                      onLaterPages=self._page_header_footer)

            logger.info(f"PDF report generated: {output_path}")
            return output_path

        except Exception as e:
            logger.error(f"PDF generation failed: {e}")
            import traceback
            logger.debug(traceback.format_exc())
            return None

    def generate_to_buffer(self) -> Optional[io.BytesIO]:
        """Generate PDF into a memory buffer (for HTTP download)."""
        if not REPORTLAB_AVAILABLE:
            return None

        try:
            buf = io.BytesIO()

            stats = self.db.get_total_stats()
            cycles = self.db.get_cycle_history(500)
            severity = self.db.get_severity_over_time(500)
            top_devices = self.db.get_top_devices(30)
            alerts_hist = self.db.get_alert_history(200)
            sessions = self.db.get_session_summaries()
            encryption = self.db.get_encryption_over_time(500)
            risk_tl = self.db.get_risk_timeline(500)
            finding_types = self.db.get_finding_type_trend(500)
            action_stats = self.db.get_action_stats()
            action_history = self.db.get_action_history(100)
            db_info = self.db.get_db_info()

            doc = SimpleDocTemplate(
                buf,
                pagesize=A4,
                topMargin=20 * mm,
                bottomMargin=20 * mm,
                leftMargin=18 * mm,
                rightMargin=18 * mm,
                title="WirelessGuard AI Security Report",
                author="WirelessGuard AI Framework",
            )

            styles = _get_styles()
            story = []

            story += self._build_cover(styles, stats, db_info)
            story.append(PageBreak())
            story += self._build_toc(styles)
            story.append(PageBreak())
            story += self._build_executive_summary(styles, stats, sessions, action_stats)
            story.append(PageBreak())
            story += self._build_risk_section(styles, stats, risk_tl)
            story += self._build_findings_section(styles, stats, finding_types)
            story += self._build_device_section(styles, stats, top_devices)
            story += self._build_encryption_section(styles, stats, encryption)
            story += self._build_alerts_section(styles, alerts_hist)
            story += self._build_actions_section(styles, action_stats, action_history)
            story += self._build_session_section(styles, sessions)
            story += self._build_recommendations(styles, stats, top_devices)

            doc.build(story, onFirstPage=self._page_header_footer,
                      onLaterPages=self._page_header_footer)

            buf.seek(0)
            return buf

        except Exception as e:
            logger.error(f"PDF buffer generation failed: {e}")
            return None

    # ------------------------------------------------------------------ #
    # Page header/footer
    # ------------------------------------------------------------------ #
    @staticmethod
    def _page_header_footer(canvas, doc):
        canvas.saveState()
        w, h = A4

        # Header line
        canvas.setStrokeColor(CLR_PRIMARY)
        canvas.setLineWidth(0.5)
        canvas.line(18 * mm, h - 15 * mm, w - 18 * mm, h - 15 * mm)

        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(CLR_MUTED)
        canvas.drawString(18 * mm, h - 13 * mm, "WirelessGuard AI — Security Report")
        canvas.drawRightString(w - 18 * mm, h - 13 * mm,
                               datetime.now().strftime("%Y-%m-%d %H:%M"))

        # Footer
        canvas.setStrokeColor(CLR_BORDER)
        canvas.line(18 * mm, 15 * mm, w - 18 * mm, 15 * mm)
        canvas.setFont("Helvetica", 7)
        canvas.drawString(18 * mm, 10 * mm, "CONFIDENTIAL — For authorized personnel only")
        canvas.drawRightString(w - 18 * mm, 10 * mm, f"Page {doc.page}")

        canvas.restoreState()

    # ------------------------------------------------------------------ #
    # Sections
    # ------------------------------------------------------------------ #
    def _build_cover(self, styles, stats, db_info):
        """Build the cover page."""
        elements = []
        elements.append(Spacer(1, 60 * mm))

        # Title block with background
        title_data = [[
            Paragraph("WIRELESS NETWORK<br/>SECURITY REPORT", styles["CoverTitle"])
        ]]
        title_table = Table(title_data, colWidths=[170 * mm])
        title_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), CLR_HEADER_BG),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 20),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 20),
            ("LEFTPADDING", (0, 0), (-1, -1), 20),
            ("RIGHTPADDING", (0, 0), (-1, -1), 20),
            ("ROUNDEDCORNERS", [8, 8, 8, 8]),
        ]))
        elements.append(title_table)
        elements.append(Spacer(1, 10 * mm))

        elements.append(Paragraph(
            "AI Agent-Based Wireless Network Monitoring Framework",
            styles["CoverSub"],
        ))
        elements.append(Spacer(1, 5 * mm))
        elements.append(Paragraph(
            f"Generated: {datetime.now().strftime('%B %d, %Y at %H:%M:%S')}",
            styles["CoverSub"],
        ))
        elements.append(Spacer(1, 3 * mm))
        elements.append(Paragraph(
            f"Data Range: {stats.get('first_seen', 'N/A')[:10]} — {stats.get('last_seen', 'N/A')[:10]}",
            styles["CoverSub"],
        ))
        elements.append(Spacer(1, 20 * mm))

        # Summary stats on cover
        summary_data = [[
            self._stat_cell(styles, str(stats.get("total_cycles", 0)), "Monitoring\nCycles"),
            self._stat_cell(styles, str(stats.get("total_findings", 0)), "Security\nFindings"),
            self._stat_cell(styles, str(stats.get("total_alerts", 0)), "Alerts\nGenerated"),
            self._stat_cell(styles, str(stats.get("unique_aps", 0)), "Unique\nAPs"),
        ]]

        summary_table = Table(summary_data, colWidths=[42 * mm] * 4)
        summary_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), CLR_SURFACE),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 10),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
            ("BOX", (0, 0), (-1, -1), 0.5, CLR_BORDER),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, CLR_BORDER),
            ("ROUNDEDCORNERS", [6, 6, 6, 6]),
        ]))
        elements.append(summary_table)

        elements.append(Spacer(1, 30 * mm))
        elements.append(Paragraph(
            "Powered by WirelessGuard AI | Kismet • Aircrack-ng • Wireshark • Gemini 2.0 Flash",
            styles["CoverSub"],
        ))

        return elements

    def _stat_cell(self, styles, value, label):
        """Create a stat cell for tables."""
        return [
            Paragraph(value, styles["StatValue"]),
            Paragraph(label, styles["StatLabel"]),
        ]

    def _build_toc(self, styles):
        """Table of contents."""
        elements = []
        elements.append(Paragraph("TABLE OF CONTENTS", styles["SectionTitle"]))
        elements.append(Spacer(1, 5 * mm))

        toc_items = [
            ("1.", "Executive Summary"),
            ("2.", "Risk Assessment"),
            ("3.", "Security Findings Summary"),
            ("4.", "Device Inventory"),
            ("5.", "Encryption Analysis"),
            ("6.", "Alerts Analysis"),
            ("7.", "Response Actions"),
            ("8.", "Session History"),
            ("9.", "Recommendations"),
        ]

        for num, title in toc_items:
            elements.append(Paragraph(
                f"<b>{num}</b> &nbsp; {title}",
                ParagraphStyle(
                    "TOCItem",
                    parent=styles["BodyText2"],
                    fontSize=11,
                    leading=18,
                    leftIndent=10,
                    spaceBefore=4,
                ),
            ))

        return elements

    def _build_executive_summary(self, styles, stats, sessions, action_stats):
        """Executive summary section."""
        elements = []
        elements.append(Paragraph("1. EXECUTIVE SUMMARY", styles["SectionTitle"]))
        elements.append(Spacer(1, 3 * mm))

        # Risk overview
        risk_dist = stats.get("risk_distribution", {})
        dominant_risk = max(risk_dist, key=risk_dist.get) if risk_dist else "UNKNOWN"
        critical_count = risk_dist.get("CRITICAL", 0)
        high_count = risk_dist.get("HIGH", 0)

        summary_text = (
            f"This report covers <b>{stats.get('total_cycles', 0)}</b> monitoring cycles "
            f"across <b>{len(sessions)}</b> monitoring sessions, spanning from "
            f"{stats.get('first_seen', 'N/A')[:19]} to {stats.get('last_seen', 'N/A')[:19]}. "
            f"The system analyzed <b>{stats.get('unique_aps', 0)}</b> unique access points "
            f"and <b>{stats.get('unique_clients', 0)}</b> client devices. "
            f"A total of <b>{stats.get('total_findings', 0)}</b> security findings were identified "
            f"with an average of <b>{stats.get('avg_findings_per_cycle', 0)}</b> findings per cycle. "
            f"<b>{stats.get('total_alerts', 0)}</b> security alerts were generated."
        )
        elements.append(Paragraph(summary_text, styles["BodyText2"]))
        elements.append(Spacer(1, 3 * mm))

        if critical_count > 0 or high_count > 0:
            alert_text = (
                f"<font color='#ef4444'><b>WARNING:</b></font> "
                f"The assessment identified <b>{critical_count}</b> CRITICAL and "
                f"<b>{high_count}</b> HIGH risk cycles. Immediate remediation action "
                f"is recommended for all critical findings."
            )
            elements.append(Paragraph(alert_text, styles["BodyText2"]))
            elements.append(Spacer(1, 3 * mm))

        # Response actions summary
        total_actions = action_stats.get("total_actions", 0)
        if total_actions > 0:
            by_status = action_stats.get("by_status", {})
            actions_text = (
                f"The autonomous response engine processed <b>{total_actions}</b> actions: "
                f"<b>{by_status.get('completed', 0) + by_status.get('auto', 0)}</b> auto-resolved, "
                f"<b>{by_status.get('pending', 0)}</b> pending approval, "
                f"<b>{by_status.get('denied', 0)}</b> denied by operator."
            )
            elements.append(Paragraph(actions_text, styles["BodyText2"]))
            elements.append(Spacer(1, 3 * mm))

        # Key metrics table
        elements.append(Paragraph("Key Metrics", styles["SubSection"]))
        metrics_data = [
            [Paragraph("<b>Metric</b>", styles["TableHeader"]),
             Paragraph("<b>Value</b>", styles["TableHeader"])],
            ["Total Monitoring Cycles", str(stats.get("total_cycles", 0))],
            ["Total Security Findings", str(stats.get("total_findings", 0))],
            ["Total Alerts Generated", str(stats.get("total_alerts", 0))],
            ["Unique Access Points", str(stats.get("unique_aps", 0))],
            ["Unique Client Devices", str(stats.get("unique_clients", 0))],
            ["Avg Findings/Cycle", str(stats.get("avg_findings_per_cycle", 0))],
            ["Max Findings in a Cycle", str(stats.get("max_findings_in_cycle", 0))],
            ["Avg Analysis Duration", f"{stats.get('avg_duration', 0)}s"],
            ["LLM Usage", f"{stats.get('llm_usage_pct', 0)}%"],
            ["Dominant Risk Level", dominant_risk],
            ["Monitoring Sessions", str(len(sessions))],
        ]

        metrics_table = Table(metrics_data, colWidths=[90 * mm, 80 * mm])
        metrics_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), CLR_HEADER_BG),
            ("TEXTCOLOR", (0, 0), (-1, 0), CLR_WHITE),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("ALIGN", (1, 0), (1, -1), "CENTER"),
            ("BACKGROUND", (0, 1), (-1, -1), CLR_LIGHTGRAY),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [CLR_WHITE, CLR_LIGHTGRAY]),
            ("BOX", (0, 0), (-1, -1), 0.5, CLR_BORDER),
            ("INNERGRID", (0, 0), (-1, -1), 0.25, CLR_BORDER),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ]))
        elements.append(metrics_table)

        return elements

    def _build_risk_section(self, styles, stats, risk_tl):
        """Risk assessment section."""
        elements = []
        elements.append(Paragraph("2. RISK ASSESSMENT", styles["SectionTitle"]))
        elements.append(Spacer(1, 3 * mm))

        risk_dist = stats.get("risk_distribution", {})
        total = sum(risk_dist.values()) or 1

        elements.append(Paragraph("Risk Level Distribution:", styles["SubSection"]))

        risk_data = [[
            Paragraph("<b>Risk Level</b>", styles["TableHeader"]),
            Paragraph("<b>Cycles</b>", styles["TableHeader"]),
            Paragraph("<b>Percentage</b>", styles["TableHeader"]),
        ]]

        for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NOMINAL", "UNKNOWN"]:
            count = risk_dist.get(level, 0)
            if count > 0:
                pct = f"{count / total * 100:.1f}%"
                risk_data.append([level, str(count), pct])

        risk_table = Table(risk_data, colWidths=[60 * mm, 50 * mm, 60 * mm])
        risk_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), CLR_HEADER_BG),
            ("TEXTCOLOR", (0, 0), (-1, 0), CLR_WHITE),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("ALIGN", (1, 0), (-1, -1), "CENTER"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [CLR_WHITE, CLR_LIGHTGRAY]),
            ("BOX", (0, 0), (-1, -1), 0.5, CLR_BORDER),
            ("INNERGRID", (0, 0), (-1, -1), 0.25, CLR_BORDER),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        elements.append(risk_table)
        elements.append(Spacer(1, 5 * mm))

        # Risk trend analysis
        if risk_tl:
            crit_cycles = [r for r in risk_tl if r.get("risk_level") == "CRITICAL"]
            high_cycles = [r for r in risk_tl if r.get("risk_level") == "HIGH"]
            if crit_cycles:
                elements.append(Paragraph(
                    f"<font color='#ef4444'><b>{len(crit_cycles)} CRITICAL risk cycles detected.</b></font> "
                    f"These cycles had the highest threat levels and require immediate security review.",
                    styles["BodyText2"],
                ))
            if high_cycles:
                elements.append(Paragraph(
                    f"<font color='#f97316'><b>{len(high_cycles)} HIGH risk cycles identified</b></font> "
                    f"indicating significant security concerns in the monitored environment.",
                    styles["BodyText2"],
                ))
            elements.append(Spacer(1, 3 * mm))

        return elements

    def _build_findings_section(self, styles, stats, finding_types):
        """Security findings summary."""
        elements = []
        elements.append(Paragraph("3. SECURITY FINDINGS SUMMARY", styles["SectionTitle"]))
        elements.append(Spacer(1, 3 * mm))

        sev_dist = stats.get("severity_distribution", {})
        total = sum(sev_dist.values()) or 1

        elements.append(Paragraph("Severity Breakdown:", styles["SubSection"]))

        sev_data = [[
            Paragraph("<b>Severity</b>", styles["TableHeader"]),
            Paragraph("<b>Count</b>", styles["TableHeader"]),
            Paragraph("<b>Percentage</b>", styles["TableHeader"]),
        ]]
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            count = sev_dist.get(sev, 0)
            if count > 0:
                sev_data.append([sev, str(count), f"{count / total * 100:.1f}%"])

        sev_table = Table(sev_data, colWidths=[60 * mm, 50 * mm, 60 * mm])
        sev_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), CLR_HEADER_BG),
            ("TEXTCOLOR", (0, 0), (-1, 0), CLR_WHITE),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("ALIGN", (1, 0), (-1, -1), "CENTER"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [CLR_WHITE, CLR_LIGHTGRAY]),
            ("BOX", (0, 0), (-1, -1), 0.5, CLR_BORDER),
            ("INNERGRID", (0, 0), (-1, -1), 0.25, CLR_BORDER),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        elements.append(sev_table)
        elements.append(Spacer(1, 5 * mm))

        # Top finding types
        top_types = stats.get("top_finding_types", {})
        if top_types:
            elements.append(Paragraph("Most Common Finding Types:", styles["SubSection"]))
            type_data = [[
                Paragraph("<b>Finding Type</b>", styles["TableHeader"]),
                Paragraph("<b>Occurrences</b>", styles["TableHeader"]),
            ]]
            for ftype, count in list(top_types.items())[:10]:
                type_data.append([ftype or "Unknown", str(count)])

            type_table = Table(type_data, colWidths=[110 * mm, 60 * mm])
            type_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), CLR_HEADER_BG),
                ("TEXTCOLOR", (0, 0), (-1, 0), CLR_WHITE),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("ALIGN", (1, 0), (1, -1), "CENTER"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [CLR_WHITE, CLR_LIGHTGRAY]),
                ("BOX", (0, 0), (-1, -1), 0.5, CLR_BORDER),
                ("INNERGRID", (0, 0), (-1, -1), 0.25, CLR_BORDER),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ]))
            elements.append(type_table)
            elements.append(Spacer(1, 3 * mm))

        return elements

    def _build_device_section(self, styles, stats, top_devices):
        """Device inventory section."""
        elements = []
        elements.append(Paragraph("4. DEVICE INVENTORY", styles["SectionTitle"]))
        elements.append(Spacer(1, 3 * mm))

        elements.append(Paragraph(
            f"The monitoring system discovered <b>{stats.get('unique_aps', 0)}</b> unique access points "
            f"and <b>{stats.get('unique_clients', 0)}</b> unique client devices across all sessions.",
            styles["BodyText2"],
        ))
        elements.append(Spacer(1, 3 * mm))

        if top_devices:
            elements.append(Paragraph("Most Frequently Observed Access Points:", styles["SubSection"]))

            dev_data = [[
                Paragraph("<b>SSID</b>", styles["TableHeader"]),
                Paragraph("<b>MAC Address</b>", styles["TableHeader"]),
                Paragraph("<b>Encryption</b>", styles["TableHeader"]),
                Paragraph("<b>Times Seen</b>", styles["TableHeader"]),
                Paragraph("<b>First Seen</b>", styles["TableHeader"]),
            ]]

            for d in top_devices[:15]:
                dev_data.append([
                    Paragraph(d.get("ssid", "Hidden") or "Hidden", styles["TableCell"]),
                    Paragraph(d.get("mac", ""), styles["TableCell"]),
                    Paragraph(d.get("encryption", "Unknown") or "Unknown", styles["TableCell"]),
                    str(d.get("seen_count", 0)),
                    (d.get("first_seen", "")[:16] if d.get("first_seen") else ""),
                ])

            dev_table = Table(dev_data, colWidths=[38 * mm, 38 * mm, 32 * mm, 22 * mm, 38 * mm])
            dev_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), CLR_HEADER_BG),
                ("TEXTCOLOR", (0, 0), (-1, 0), CLR_WHITE),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 7),
                ("ALIGN", (3, 0), (3, -1), "CENTER"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [CLR_WHITE, CLR_LIGHTGRAY]),
                ("BOX", (0, 0), (-1, -1), 0.5, CLR_BORDER),
                ("INNERGRID", (0, 0), (-1, -1), 0.25, CLR_BORDER),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ]))
            elements.append(dev_table)
            elements.append(Spacer(1, 3 * mm))

        return elements

    def _build_encryption_section(self, styles, stats, encryption):
        """Encryption analysis section."""
        elements = []
        elements.append(Paragraph("5. ENCRYPTION ANALYSIS", styles["SectionTitle"]))
        elements.append(Spacer(1, 3 * mm))

        # Aggregate encryption from latest cycle
        if encryption:
            latest = encryption[-1] if encryption else {}
            total = sum(v for k, v in latest.items() if k != "cycle") or 1

            enc_data = [[
                Paragraph("<b>Protocol</b>", styles["TableHeader"]),
                Paragraph("<b>Network Count</b>", styles["TableHeader"]),
                Paragraph("<b>Percentage</b>", styles["TableHeader"]),
                Paragraph("<b>Security Rating</b>", styles["TableHeader"]),
            ]]

            ratings = {
                "WPA3": ("Excellent", CLR_GREEN),
                "WPA2-EAP": ("Strong", CLR_GREEN),
                "WPA2": ("Good", CLR_PRIMARY),
                "WPA": ("Weak", CLR_YELLOW),
                "WEP": ("Critical - Broken", CLR_RED),
                "Open": ("Critical - None", CLR_RED),
                "OPN": ("Critical - None", CLR_RED),
            }

            for proto, count in sorted(latest.items(), key=lambda x: -x[1] if x[0] != "cycle" else 0):
                if proto == "cycle":
                    continue
                pct = f"{count / total * 100:.1f}%"
                rating, color = ratings.get(proto, ("Unknown", CLR_MUTED))
                enc_data.append([
                    proto, str(count), pct,
                    Paragraph(f"<font color='{color.hexval()}'><b>{rating}</b></font>", styles["TableCell"]),
                ])

            enc_table = Table(enc_data, colWidths=[40 * mm, 40 * mm, 35 * mm, 55 * mm])
            enc_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), CLR_HEADER_BG),
                ("TEXTCOLOR", (0, 0), (-1, 0), CLR_WHITE),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("ALIGN", (1, 0), (2, -1), "CENTER"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [CLR_WHITE, CLR_LIGHTGRAY]),
                ("BOX", (0, 0), (-1, -1), 0.5, CLR_BORDER),
                ("INNERGRID", (0, 0), (-1, -1), 0.25, CLR_BORDER),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ]))
            elements.append(enc_table)
            elements.append(Spacer(1, 3 * mm))

        return elements

    def _build_alerts_section(self, styles, alerts_hist):
        """Alerts analysis section."""
        elements = []
        elements.append(Paragraph("6. ALERTS ANALYSIS", styles["SectionTitle"]))
        elements.append(Spacer(1, 3 * mm))

        if not alerts_hist:
            elements.append(Paragraph("No alerts were generated during the monitoring period.", styles["BodyText2"]))
            return elements

        elements.append(Paragraph(
            f"A total of <b>{len(alerts_hist)}</b> security alerts were generated. "
            f"Below are the most recent alerts:",
            styles["BodyText2"],
        ))
        elements.append(Spacer(1, 3 * mm))

        alert_data = [[
            Paragraph("<b>Severity</b>", styles["TableHeader"]),
            Paragraph("<b>Type</b>", styles["TableHeader"]),
            Paragraph("<b>Description</b>", styles["TableHeader"]),
            Paragraph("<b>Cycle</b>", styles["TableHeader"]),
        ]]

        for a in alerts_hist[:30]:
            alert_data.append([
                Paragraph(
                    f"<font color='{SEVERITY_COLORS.get(a.get('severity', 'INFO'), CLR_MUTED).hexval()}'>"
                    f"<b>{a.get('severity', 'INFO')}</b></font>",
                    styles["TableCell"],
                ),
                Paragraph(str(a.get("alert_type", "") or a.get("type", "")), styles["TableCell"]),
                Paragraph(str(a.get("description", ""))[:100], styles["TableCell"]),
                str(a.get("cycle_num", "")),
            ])

        alert_table = Table(alert_data, colWidths=[22 * mm, 35 * mm, 90 * mm, 18 * mm])
        alert_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), CLR_HEADER_BG),
            ("TEXTCOLOR", (0, 0), (-1, 0), CLR_WHITE),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [CLR_WHITE, CLR_LIGHTGRAY]),
            ("BOX", (0, 0), (-1, -1), 0.5, CLR_BORDER),
            ("INNERGRID", (0, 0), (-1, -1), 0.25, CLR_BORDER),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ]))
        elements.append(alert_table)
        elements.append(Spacer(1, 3 * mm))

        return elements

    def _build_actions_section(self, styles, action_stats, action_history):
        """Response actions section."""
        elements = []
        elements.append(Paragraph("7. AUTONOMOUS RESPONSE ACTIONS", styles["SectionTitle"]))
        elements.append(Spacer(1, 3 * mm))

        total = action_stats.get("total_actions", 0)
        if total == 0:
            elements.append(Paragraph(
                "No autonomous response actions were triggered during the monitoring period. "
                "The response engine is configured to auto-resolve non-critical threats and "
                "require operator approval for critical actions.",
                styles["BodyText2"],
            ))
            return elements

        by_status = action_stats.get("by_status", {})
        by_type = action_stats.get("by_type", {})

        elements.append(Paragraph(
            f"The response engine processed <b>{total}</b> actions:",
            styles["BodyText2"],
        ))
        elements.append(Spacer(1, 2 * mm))

        # Status breakdown
        status_data = [[
            Paragraph("<b>Status</b>", styles["TableHeader"]),
            Paragraph("<b>Count</b>", styles["TableHeader"]),
        ]]
        for status, count in sorted(by_status.items()):
            status_data.append([status.title(), str(count)])

        status_table = Table(status_data, colWidths=[85 * mm, 85 * mm])
        status_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), CLR_HEADER_BG),
            ("TEXTCOLOR", (0, 0), (-1, 0), CLR_WHITE),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("ALIGN", (1, 0), (1, -1), "CENTER"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [CLR_WHITE, CLR_LIGHTGRAY]),
            ("BOX", (0, 0), (-1, -1), 0.5, CLR_BORDER),
            ("INNERGRID", (0, 0), (-1, -1), 0.25, CLR_BORDER),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ]))
        elements.append(status_table)
        elements.append(Spacer(1, 3 * mm))

        # Recent actions
        if action_history:
            elements.append(Paragraph("Recent Actions:", styles["SubSection"]))

            act_data = [[
                Paragraph("<b>ID</b>", styles["TableHeader"]),
                Paragraph("<b>Type</b>", styles["TableHeader"]),
                Paragraph("<b>Target</b>", styles["TableHeader"]),
                Paragraph("<b>Status</b>", styles["TableHeader"]),
                Paragraph("<b>Result</b>", styles["TableHeader"]),
            ]]

            for a in action_history[:20]:
                act_data.append([
                    Paragraph(str(a.get("action_id", "")), styles["TableCell"]),
                    Paragraph(str(a.get("action_type", "")), styles["TableCell"]),
                    Paragraph(str(a.get("target", ""))[:20], styles["TableCell"]),
                    Paragraph(str(a.get("status", "")), styles["TableCell"]),
                    Paragraph(str(a.get("result", ""))[:50], styles["TableCell"]),
                ])

            act_table = Table(act_data, colWidths=[22 * mm, 35 * mm, 35 * mm, 22 * mm, 55 * mm])
            act_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), CLR_HEADER_BG),
                ("TEXTCOLOR", (0, 0), (-1, 0), CLR_WHITE),
                ("FONTSIZE", (0, 0), (-1, -1), 7),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [CLR_WHITE, CLR_LIGHTGRAY]),
                ("BOX", (0, 0), (-1, -1), 0.5, CLR_BORDER),
                ("INNERGRID", (0, 0), (-1, -1), 0.25, CLR_BORDER),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ]))
            elements.append(act_table)

        elements.append(Spacer(1, 3 * mm))
        return elements

    def _build_session_section(self, styles, sessions):
        """Session history."""
        elements = []
        elements.append(Paragraph("8. SESSION HISTORY", styles["SectionTitle"]))
        elements.append(Spacer(1, 3 * mm))

        if not sessions:
            elements.append(Paragraph("No sessions recorded.", styles["BodyText2"]))
            return elements

        sess_data = [[
            Paragraph("<b>Start</b>", styles["TableHeader"]),
            Paragraph("<b>End</b>", styles["TableHeader"]),
            Paragraph("<b>Cycles</b>", styles["TableHeader"]),
            Paragraph("<b>Findings</b>", styles["TableHeader"]),
            Paragraph("<b>Alerts</b>", styles["TableHeader"]),
            Paragraph("<b>Risk</b>", styles["TableHeader"]),
        ]]

        for s in sessions:
            risk = s.get("dominant_risk", "UNKNOWN")
            color = SEVERITY_COLORS.get(risk, CLR_MUTED)
            sess_data.append([
                Paragraph(str(s.get("start", ""))[:16], styles["TableCell"]),
                Paragraph(str(s.get("end", ""))[:16], styles["TableCell"]),
                str(s.get("cycles", 0)),
                str(s.get("findings", 0)),
                str(s.get("alerts", 0)),
                Paragraph(f"<font color='{color.hexval()}'><b>{risk}</b></font>", styles["TableCell"]),
            ])

        sess_table = Table(sess_data, colWidths=[32 * mm, 32 * mm, 20 * mm, 24 * mm, 20 * mm, 38 * mm])
        sess_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), CLR_HEADER_BG),
            ("TEXTCOLOR", (0, 0), (-1, 0), CLR_WHITE),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("ALIGN", (2, 0), (4, -1), "CENTER"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [CLR_WHITE, CLR_LIGHTGRAY]),
            ("BOX", (0, 0), (-1, -1), 0.5, CLR_BORDER),
            ("INNERGRID", (0, 0), (-1, -1), 0.25, CLR_BORDER),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ]))
        elements.append(sess_table)
        elements.append(Spacer(1, 3 * mm))

        return elements

    def _build_recommendations(self, styles, stats, top_devices):
        """Recommendations section."""
        elements = []
        elements.append(Paragraph("9. RECOMMENDATIONS", styles["SectionTitle"]))
        elements.append(Spacer(1, 3 * mm))

        recs = []

        sev_dist = stats.get("severity_distribution", {})
        risk_dist = stats.get("risk_distribution", {})

        # Critical findings
        if sev_dist.get("CRITICAL", 0) > 0:
            recs.append((
                "CRITICAL",
                "Address Critical Security Findings Immediately",
                f"{sev_dist['CRITICAL']} critical findings detected. "
                "These represent severe security vulnerabilities that could lead to "
                "data breaches, unauthorized access, or network compromise. "
                "Immediate remediation is required."
            ))

        # Weak encryption
        top_types = stats.get("top_finding_types", {})
        weak_enc_types = [t for t in top_types if "ENCRYPT" in t.upper() or "WEP" in t.upper() or "OPEN" in t.upper()]
        if weak_enc_types:
            total_weak = sum(top_types[t] for t in weak_enc_types)
            recs.append((
                "HIGH",
                "Upgrade Weak Encryption Protocols",
                f"{total_weak} findings related to weak encryption. "
                "All WEP and Open networks should be upgraded to WPA2-AES or WPA3-SAE. "
                "WEP can be cracked in minutes and Open networks offer zero protection."
            ))

        # Rogue APs
        rogue_types = [t for t in top_types if "ROGUE" in t.upper() or "EVIL" in t.upper() or "UNAUTHORIZED" in t.upper()]
        if rogue_types:
            total_rogue = sum(top_types[t] for t in rogue_types)
            recs.append((
                "HIGH",
                "Investigate Rogue Access Points",
                f"{total_rogue} rogue/unauthorized AP detections. "
                "Deploy 802.1X authentication and Wireless Intrusion Prevention System (WIPS). "
                "Physically locate and remove unauthorized access points."
            ))

        # Deauth attacks
        deauth_types = [t for t in top_types if "DEAUTH" in t.upper()]
        if deauth_types:
            recs.append((
                "MEDIUM",
                "Mitigate Deauthentication Attacks",
                "Deauthentication attacks detected. Enable 802.11w (Protected Management Frames) "
                "on all access points. This prevents spoofed deauth frames from disconnecting clients."
            ))

        # General
        recs.append((
            "MEDIUM",
            "Continuous Monitoring",
            "Maintain 24/7 wireless monitoring with WirelessGuard AI. "
            "Enable automatic response actions for non-critical threats. "
            "Review security reports weekly and after any critical alert."
        ))

        recs.append((
            "LOW",
            "Network Segmentation",
            "Implement network segmentation to isolate IoT devices, guest networks, "
            "and critical infrastructure. Use VLANs and firewall rules to limit lateral movement."
        ))

        recs.append((
            "LOW",
            "Security Awareness Training",
            "Train staff to recognize social engineering attacks, rogue AP threats, "
            "and proper WiFi security practices. Regular phishing simulations recommended."
        ))

        # Build table
        rec_data = [[
            Paragraph("<b>Priority</b>", styles["TableHeader"]),
            Paragraph("<b>Recommendation</b>", styles["TableHeader"]),
            Paragraph("<b>Details</b>", styles["TableHeader"]),
        ]]

        for priority, title, desc in recs:
            color = SEVERITY_COLORS.get(priority, CLR_MUTED)
            rec_data.append([
                Paragraph(f"<font color='{color.hexval()}'><b>{priority}</b></font>", styles["TableCell"]),
                Paragraph(f"<b>{title}</b>", styles["TableCell"]),
                Paragraph(desc, styles["TableCell"]),
            ])

        rec_table = Table(rec_data, colWidths=[22 * mm, 50 * mm, 98 * mm])
        rec_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), CLR_HEADER_BG),
            ("TEXTCOLOR", (0, 0), (-1, 0), CLR_WHITE),
            ("FONTSIZE", (0, 0), (-1, -1), 7.5),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [CLR_WHITE, CLR_LIGHTGRAY]),
            ("BOX", (0, 0), (-1, -1), 0.5, CLR_BORDER),
            ("INNERGRID", (0, 0), (-1, -1), 0.25, CLR_BORDER),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ]))
        elements.append(rec_table)
        elements.append(Spacer(1, 10 * mm))

        # Disclaimer
        elements.append(Paragraph(
            "<i>This report was generated automatically by WirelessGuard AI. "
            "Findings are based on passive and active wireless monitoring data collected "
            "by Kismet, Aircrack-ng, and Wireshark, analyzed by the Gemini 2.0 Flash AI model. "
            "This report should be reviewed by a qualified security professional before "
            "taking remediation actions.</i>",
            ParagraphStyle("Disclaimer", parent=styles["BodyText2"],
                          fontSize=7, textColor=CLR_MUTED, alignment=TA_JUSTIFY),
        ))

        return elements
