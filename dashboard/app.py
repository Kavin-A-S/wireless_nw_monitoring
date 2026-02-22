"""
WirelessGuard AI - Web Dashboard
Real-time monitoring dashboard using Flask and SocketIO.
"""

import io
import json
import logging
import os
from datetime import datetime
from typing import Any, Callable, Dict, Optional

from flask import Flask, jsonify, render_template, request, send_file
from flask_socketio import SocketIO

logger = logging.getLogger("wirelessguard.dashboard")


def create_dashboard(
    config: Dict[str, Any],
    get_status_fn: Callable,
    get_analysis_fn: Callable,
    get_alerts_fn: Callable,
    get_alert_summary_fn: Callable,
    acknowledge_alert_fn: Callable,
    get_agent_status_fn: Callable,
    get_collector_status_fn: Callable,
    get_detector_stats_fn: Callable,
    db=None,
    nl_query_engine=None,
    report_generator=None,
    response_engine=None,
) -> tuple:
    """
    Create and configure the Flask dashboard application.

    Returns:
        Tuple of (Flask app, SocketIO instance)
    """
    template_dir = os.path.join(os.path.dirname(__file__), "templates")
    static_dir = os.path.join(os.path.dirname(__file__), "static")

    app = Flask(
        __name__,
        template_folder=template_dir,
        static_folder=static_dir,
    )
    app.config["SECRET_KEY"] = "wirelessguard-secret-key"

    socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

    # ---- Routes ----

    @app.route("/")
    def index():
        """Main dashboard page."""
        return render_template("index.html")

    @app.route("/api/status")
    def api_status():
        """Get overall system status."""
        try:
            return jsonify({
                "status": "ok",
                "timestamp": datetime.now().isoformat(),
                "system": get_status_fn(),
            })
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/analysis")
    def api_analysis():
        """Get latest analysis results."""
        try:
            analysis = get_analysis_fn()
            if analysis:
                return jsonify({"status": "ok", "analysis": analysis})
            return jsonify({"status": "ok", "analysis": None, "message": "No analysis yet"})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/alerts")
    def api_alerts():
        """Get active alerts."""
        try:
            severity = request.args.get("severity")
            limit = int(request.args.get("limit", 50))
            alerts = get_alerts_fn(severity=severity, limit=limit)
            return jsonify({"status": "ok", "alerts": alerts, "count": len(alerts)})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/alerts/summary")
    def api_alert_summary():
        """Get alert summary."""
        try:
            return jsonify({"status": "ok", "summary": get_alert_summary_fn()})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/alerts/<alert_id>/acknowledge", methods=["POST"])
    def api_acknowledge_alert(alert_id):
        """Acknowledge an alert."""
        try:
            success = acknowledge_alert_fn(alert_id)
            return jsonify({"status": "ok" if success else "not_found"})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/agent")
    def api_agent():
        """Get agent status."""
        try:
            return jsonify({"status": "ok", "agent": get_agent_status_fn()})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/collectors")
    def api_collectors():
        """Get collector statuses."""
        try:
            return jsonify({"status": "ok", "collectors": get_collector_status_fn()})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/detector")
    def api_detector():
        """Get anomaly detector stats."""
        try:
            return jsonify({"status": "ok", "detector": get_detector_stats_fn()})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    # ---- Historical / Analytics API routes (SQLite backed) ----

    @app.route("/api/history/stats")
    def api_history_stats():
        """Get aggregate statistics across all stored cycles."""
        if not db:
            return jsonify({"status": "error", "message": "Database not available"}), 503
        try:
            return jsonify({"status": "ok", "stats": db.get_total_stats()})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/history/cycles")
    def api_history_cycles():
        """Cycle-level trend data."""
        if not db:
            return jsonify({"status": "error", "message": "Database not available"}), 503
        try:
            limit = int(request.args.get("limit", 100))
            return jsonify({"status": "ok", "cycles": db.get_cycle_history(limit)})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/history/severity")
    def api_history_severity():
        """Findings severity breakdown over time."""
        if not db:
            return jsonify({"status": "error", "message": "Database not available"}), 503
        try:
            limit = int(request.args.get("limit", 50))
            return jsonify({"status": "ok", "severity": db.get_severity_over_time(limit)})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/history/encryption")
    def api_history_encryption():
        """Encryption distribution over time."""
        if not db:
            return jsonify({"status": "error", "message": "Database not available"}), 503
        try:
            limit = int(request.args.get("limit", 50))
            return jsonify({"status": "ok", "encryption": db.get_encryption_over_time(limit)})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/history/devices")
    def api_history_devices():
        """Device count over time."""
        if not db:
            return jsonify({"status": "error", "message": "Database not available"}), 503
        try:
            limit = int(request.args.get("limit", 50))
            return jsonify({"status": "ok", "devices": db.get_unique_devices_over_time(limit)})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/history/top-devices")
    def api_history_top_devices():
        """Most frequently seen APs."""
        if not db:
            return jsonify({"status": "error", "message": "Database not available"}), 503
        try:
            limit = int(request.args.get("limit", 20))
            return jsonify({"status": "ok", "top_devices": db.get_top_devices(limit)})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/history/alerts")
    def api_history_alerts():
        """All historical alerts."""
        if not db:
            return jsonify({"status": "error", "message": "Database not available"}), 503
        try:
            limit = int(request.args.get("limit", 100))
            return jsonify({"status": "ok", "alerts": db.get_alert_history(limit)})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/history/risk-timeline")
    def api_history_risk_timeline():
        """Risk level over time."""
        if not db:
            return jsonify({"status": "error", "message": "Database not available"}), 503
        try:
            limit = int(request.args.get("limit", 100))
            return jsonify({"status": "ok", "timeline": db.get_risk_timeline(limit)})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/history/finding-types")
    def api_history_finding_types():
        """Finding type trend over time."""
        if not db:
            return jsonify({"status": "error", "message": "Database not available"}), 503
        try:
            limit = int(request.args.get("limit", 30))
            return jsonify({"status": "ok", "finding_types": db.get_finding_type_trend(limit)})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/history/sessions")
    def api_history_sessions():
        """Session summaries."""
        if not db:
            return jsonify({"status": "error", "message": "Database not available"}), 503
        try:
            return jsonify({"status": "ok", "sessions": db.get_session_summaries()})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/history/db-info")
    def api_history_db_info():
        """Database file info."""
        if not db:
            return jsonify({"status": "error", "message": "Database not available"}), 503
        try:
            return jsonify({"status": "ok", "db": db.get_db_info()})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    # ---- Natural Language Query API ----

    @app.route("/api/query", methods=["POST"])
    def api_nl_query():
        """Process a natural language query against the database."""
        if not nl_query_engine:
            return jsonify({"status": "error", "message": "NL Query engine not available"}), 503
        try:
            data = request.get_json(force=True)
            question = data.get("question", "").strip()
            session_id = data.get("session_id", "")
            if not question:
                return jsonify({"status": "error", "message": "No question provided"}), 400
            if len(question) > 500:
                return jsonify({"status": "error", "message": "Question too long (max 500 chars)"}), 400

            # Load conversation history for session memory
            chat_history = []
            if session_id and db:
                db.create_chat_session(session_id)
                chat_history = db.get_chat_messages(session_id)

            result = nl_query_engine.query(question, chat_history=chat_history)

            # Persist to chat history if session_id provided
            if session_id and db:
                import json as _json
                db.save_chat_message(session_id, "user", question)
                chart_type = result.get("chart_hint", "")
                data_j = _json.dumps(result.get("data", {}))
                db.save_chat_message(
                    session_id, "assistant", result.get("answer", ""),
                    sql_query=result.get("sql", ""),
                    data_json=data_j,
                    chart_type=chart_type,
                )
                # Auto-title session from first question
                sessions = db.get_chat_sessions(limit=200)
                sess = next((s for s in sessions if s["id"] == session_id), None)
                if sess and sess.get("title") == "New Chat":
                    title = question[:60] + ("..." if len(question) > 60 else "")
                    db.update_session_title(session_id, title)

            return jsonify({"status": "ok", **result})
        except Exception as e:
            logger.error(f"NL query error: {e}")
            return jsonify({"status": "error", "message": str(e)}), 500

    # ---- Chat History API ----

    @app.route("/api/chat/sessions")
    def api_chat_sessions():
        """Get all chat sessions."""
        if not db:
            return jsonify({"status": "ok", "sessions": []})
        try:
            return jsonify({"status": "ok", "sessions": db.get_chat_sessions()})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/chat/sessions/<session_id>/messages")
    def api_chat_messages(session_id):
        """Get messages for a chat session."""
        if not db:
            return jsonify({"status": "ok", "messages": []})
        try:
            return jsonify({"status": "ok", "messages": db.get_chat_messages(session_id)})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/chat/sessions/<session_id>", methods=["DELETE"])
    def api_delete_chat_session(session_id):
        """Delete a chat session."""
        if not db:
            return jsonify({"status": "error", "message": "DB not available"}), 503
        try:
            db.delete_chat_session(session_id)
            return jsonify({"status": "ok"})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/chat/sessions/<session_id>/title", methods=["PUT"])
    def api_rename_chat_session(session_id):
        """Rename a chat session."""
        if not db:
            return jsonify({"status": "error", "message": "DB not available"}), 503
        try:
            data = request.get_json(force=True)
            title = data.get("title", "").strip()[:80]
            if not title:
                return jsonify({"status": "error", "message": "Title required"}), 400
            db.update_session_title(session_id, title)
            return jsonify({"status": "ok"})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    # ---- PDF Report API ----

    @app.route("/api/report/generate", methods=["POST"])
    def api_generate_report():
        """Generate a PDF security report and return it for download."""
        if not report_generator:
            return jsonify({"status": "error", "message": "Report generator not available"}), 503
        if not report_generator.is_available():
            return jsonify({"status": "error", "message": "reportlab not installed. Run: pip install reportlab"}), 503
        try:
            buf = report_generator.generate_to_buffer()
            if buf is None:
                return jsonify({"status": "error", "message": "Report generation failed"}), 500

            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"WirelessGuard_Report_{ts}.pdf"

            return send_file(
                buf,
                mimetype="application/pdf",
                as_attachment=True,
                download_name=filename,
            )
        except Exception as e:
            logger.error(f"Report generation error: {e}")
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/report/status")
    def api_report_status():
        """Check if report generation is available."""
        available = report_generator is not None and report_generator.is_available()
        return jsonify({"status": "ok", "available": available})

    # ---- Response Engine API ----

    @app.route("/api/response/pending")
    def api_response_pending():
        """Get actions waiting for approval."""
        if not response_engine:
            return jsonify({"status": "ok", "actions": [], "count": 0})
        try:
            actions = response_engine.get_pending_actions()
            return jsonify({"status": "ok", "actions": actions, "count": len(actions)})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/response/all")
    def api_response_all():
        """Get all response actions."""
        if not response_engine:
            return jsonify({"status": "ok", "actions": []})
        try:
            limit = int(request.args.get("limit", 100))
            actions = response_engine.get_all_actions(limit)
            return jsonify({"status": "ok", "actions": actions})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/response/summary")
    def api_response_summary():
        """Get response engine summary."""
        if not response_engine:
            return jsonify({"status": "ok", "summary": {
                "total_actions": 0, "pending_approval": 0,
                "auto_resolved": 0, "failed": 0, "denied": 0,
                "blocked_macs": [], "rate_limited": [], "by_type": {},
            }})
        try:
            return jsonify({"status": "ok", "summary": response_engine.get_action_summary()})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/response/<action_id>/approve", methods=["POST"])
    def api_approve_action(action_id):
        """Approve a pending action."""
        if not response_engine:
            return jsonify({"status": "error", "message": "Response engine not available"}), 503
        try:
            result = response_engine.approve_action(action_id)
            if result:
                return jsonify({"status": "ok", "action": result})
            return jsonify({"status": "not_found", "message": "Action not found or not pending"}), 404
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/response/<action_id>/deny", methods=["POST"])
    def api_deny_action(action_id):
        """Deny a pending action."""
        if not response_engine:
            return jsonify({"status": "error", "message": "Response engine not available"}), 503
        try:
            result = response_engine.deny_action(action_id)
            if result:
                return jsonify({"status": "ok", "action": result})
            return jsonify({"status": "not_found", "message": "Action not found or not pending"}), 404
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route("/api/response/history")
    def api_response_history():
        """Get response action history from DB."""
        if not db:
            return jsonify({"status": "ok", "actions": []})
        try:
            limit = int(request.args.get("limit", 100))
            return jsonify({"status": "ok", "actions": db.get_action_history(limit)})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    # ---- SocketIO Events ----

    @socketio.on("connect")
    def handle_connect():
        logger.info("Dashboard client connected")

    @socketio.on("disconnect")
    def handle_disconnect():
        logger.info("Dashboard client disconnected")

    @socketio.on("request_update")
    def handle_update_request():
        """Client requests a data update."""
        try:
            analysis = get_analysis_fn()
            alerts = get_alerts_fn()
            agent = get_agent_status_fn()

            socketio.emit("data_update", {
                "analysis": analysis,
                "alerts": alerts,
                "agent": agent,
                "timestamp": datetime.now().isoformat(),
            })
        except Exception as e:
            socketio.emit("error", {"message": str(e)})

    return app, socketio


def push_update(socketio: SocketIO, event_type: str, data: Dict[str, Any]):
    """Push a real-time update to connected dashboard clients."""
    try:
        socketio.emit(event_type, {
            "data": data,
            "timestamp": datetime.now().isoformat(),
        })
    except Exception as e:
        logger.error(f"Failed to push dashboard update: {e}")
