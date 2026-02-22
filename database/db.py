"""
WirelessGuard AI - SQLite Persistence Layer
Stores all analysis data so it persists across restarts.

Tables:
  cycles          – one row per monitoring cycle
  findings        – every finding ever produced (FK → cycle)
  alerts          – every alert ever generated (FK → cycle)
  devices         – device snapshots per cycle (FK → cycle)
  encryption_snap – per-cycle encryption distribution snapshot
"""

import json
import logging
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("wirelessguard.database")


class WirelessGuardDB:
    """Thread-safe SQLite storage for WirelessGuard monitoring data."""

    DB_VERSION = 1

    def __init__(self, db_path: str = "data/wirelessguard.db"):
        self._db_path = db_path
        os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
        self._local = threading.local()
        self._write_lock = threading.Lock()
        self._init_schema()
        logger.info(f"Database initialized at {db_path}")

    # ------------------------------------------------------------------ #
    # Connection helpers (one connection per thread)
    # ------------------------------------------------------------------ #
    def _get_conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self._db_path, timeout=15)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA synchronous=NORMAL")
            self._local.conn = conn
        return conn

    @contextmanager
    def _cursor(self, commit: bool = False):
        conn = self._get_conn()
        cur = conn.cursor()
        try:
            yield cur
            if commit:
                conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            cur.close()

    # ------------------------------------------------------------------ #
    # Schema
    # ------------------------------------------------------------------ #
    def _init_schema(self):
        conn = self._get_conn()
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS cycles (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                cycle_num       INTEGER NOT NULL,
                timestamp       TEXT    NOT NULL,
                risk_level      TEXT    NOT NULL DEFAULT 'UNKNOWN',
                findings_count  INTEGER NOT NULL DEFAULT 0,
                anomalies_count INTEGER NOT NULL DEFAULT 0,
                alerts_count    INTEGER NOT NULL DEFAULT 0,
                executive_summary TEXT  DEFAULT '',
                ai_insights     TEXT    DEFAULT '',
                llm_used        INTEGER NOT NULL DEFAULT 0,
                analysis_duration REAL  NOT NULL DEFAULT 0,
                raw_json        TEXT    DEFAULT '{}'
            );

            CREATE TABLE IF NOT EXISTS findings (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                cycle_id    INTEGER NOT NULL REFERENCES cycles(id),
                severity    TEXT    NOT NULL DEFAULT 'INFO',
                type        TEXT    NOT NULL DEFAULT '',
                title       TEXT    DEFAULT '',
                description TEXT    DEFAULT '',
                recommendation TEXT DEFAULT '',
                bssid       TEXT    DEFAULT '',
                ssid        TEXT    DEFAULT '',
                evidence    TEXT    DEFAULT '{}'
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                cycle_id    INTEGER NOT NULL REFERENCES cycles(id),
                alert_uid   TEXT    NOT NULL,
                alert_type  TEXT    NOT NULL DEFAULT '',
                severity    TEXT    NOT NULL DEFAULT 'INFO',
                title       TEXT    DEFAULT '',
                description TEXT    DEFAULT '',
                recommendation TEXT DEFAULT '',
                timestamp   TEXT    NOT NULL,
                acknowledged INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS devices (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                cycle_id    INTEGER NOT NULL REFERENCES cycles(id),
                mac         TEXT    NOT NULL,
                device_type TEXT    NOT NULL DEFAULT 'ap',
                ssid        TEXT    DEFAULT '',
                channel     TEXT    DEFAULT '',
                encryption  TEXT    DEFAULT '',
                signal      TEXT    DEFAULT '',
                is_known    INTEGER NOT NULL DEFAULT 0,
                extra       TEXT    DEFAULT '{}'
            );

            CREATE TABLE IF NOT EXISTS encryption_snap (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                cycle_id   INTEGER NOT NULL REFERENCES cycles(id),
                protocol   TEXT    NOT NULL,
                count      INTEGER NOT NULL DEFAULT 0
            );

            -- indices for fast queries
            CREATE INDEX IF NOT EXISTS idx_cycles_ts ON cycles(timestamp);
            CREATE INDEX IF NOT EXISTS idx_findings_cycle ON findings(cycle_id);
            CREATE INDEX IF NOT EXISTS idx_findings_sev ON findings(severity);
            CREATE INDEX IF NOT EXISTS idx_alerts_cycle ON alerts(cycle_id);
            CREATE INDEX IF NOT EXISTS idx_devices_cycle ON devices(cycle_id);
            CREATE INDEX IF NOT EXISTS idx_devices_mac ON devices(mac);
            CREATE INDEX IF NOT EXISTS idx_encsnap_cycle ON encryption_snap(cycle_id);

            -- response actions
            CREATE TABLE IF NOT EXISTS response_actions (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                action_id   TEXT    NOT NULL UNIQUE,
                action_type TEXT    NOT NULL DEFAULT '',
                target      TEXT    DEFAULT '',
                description TEXT    DEFAULT '',
                severity    TEXT    DEFAULT 'INFO',
                status      TEXT    DEFAULT 'pending',
                requires_approval INTEGER NOT NULL DEFAULT 0,
                finding_type TEXT   DEFAULT '',
                finding_title TEXT  DEFAULT '',
                finding_bssid TEXT  DEFAULT '',
                finding_ssid  TEXT  DEFAULT '',
                result      TEXT    DEFAULT '',
                execution_log TEXT  DEFAULT '[]',
                created_at  TEXT    NOT NULL,
                executed_at TEXT    DEFAULT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_actions_status ON response_actions(status);
            CREATE INDEX IF NOT EXISTS idx_actions_created ON response_actions(created_at);

            -- chat history
            CREATE TABLE IF NOT EXISTS chat_sessions (
                id          TEXT PRIMARY KEY,
                title       TEXT DEFAULT 'New Chat',
                created_at  TEXT NOT NULL,
                updated_at  TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS chat_messages (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id  TEXT NOT NULL REFERENCES chat_sessions(id) ON DELETE CASCADE,
                role        TEXT NOT NULL DEFAULT 'user',
                content     TEXT NOT NULL DEFAULT '',
                sql_query   TEXT DEFAULT '',
                data_json   TEXT DEFAULT '{}',
                chart_type  TEXT DEFAULT '',
                timestamp   TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_chatmsg_session ON chat_messages(session_id);
            CREATE INDEX IF NOT EXISTS idx_chatsess_updated ON chat_sessions(updated_at);

            -- meta table
            CREATE TABLE IF NOT EXISTS meta (
                key   TEXT PRIMARY KEY,
                value TEXT
            );
            """
        )
        conn.commit()
        # Store version
        conn.execute(
            "INSERT OR REPLACE INTO meta(key,value) VALUES('db_version',?)",
            (str(self.DB_VERSION),),
        )
        conn.commit()

    # ------------------------------------------------------------------ #
    # WRITE: Save a full cycle
    # ------------------------------------------------------------------ #
    def save_cycle(
        self,
        cycle_num: int,
        analysis: Dict[str, Any],
        anomalies: list,
        new_alerts: list,
        networks: list,
        clients: list,
        encryption_counts: Dict[str, int],
    ) -> int:
        """
        Persist one full monitoring cycle.
        Returns the cycle row id.
        """
        with self._write_lock:
            conn = self._get_conn()
            cur = conn.cursor()
            try:
                ts = analysis.get("timestamp", datetime.now().isoformat())
                findings = analysis.get("findings", [])

                # 1. Cycle row
                cur.execute(
                    """INSERT INTO cycles
                       (cycle_num, timestamp, risk_level, findings_count,
                        anomalies_count, alerts_count, executive_summary,
                        ai_insights, llm_used, analysis_duration, raw_json)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        cycle_num,
                        ts,
                        analysis.get("risk_level", "UNKNOWN"),
                        len(findings),
                        len(anomalies),
                        len(new_alerts),
                        analysis.get("executive_summary", ""),
                        analysis.get("ai_insights", ""),
                        1 if analysis.get("llm_used") else 0,
                        analysis.get("analysis_duration", 0),
                        json.dumps(
                            {
                                k: v
                                for k, v in analysis.items()
                                if k
                                not in (
                                    "findings",
                                    "ai_insights",
                                    "_landscape",
                                    "_device_inventory",
                                    "_traffic",
                                )
                            },
                            default=str,
                        ),
                    ),
                )
                cycle_id = cur.lastrowid

                # 2. Findings
                for f in findings:
                    cur.execute(
                        """INSERT INTO findings
                           (cycle_id, severity, type, title, description,
                            recommendation, bssid, ssid, evidence)
                           VALUES (?,?,?,?,?,?,?,?,?)""",
                        (
                            cycle_id,
                            f.get("severity", "INFO"),
                            f.get("type", ""),
                            f.get("title", ""),
                            f.get("description", ""),
                            f.get("recommendation", ""),
                            f.get("bssid", ""),
                            f.get("ssid", ""),
                            json.dumps(f.get("evidence", {}), default=str),
                        ),
                    )

                # 3. Alerts
                for alert in new_alerts:
                    a = alert if isinstance(alert, dict) else alert.to_dict()
                    cur.execute(
                        """INSERT INTO alerts
                           (cycle_id, alert_uid, alert_type, severity, title,
                            description, recommendation, timestamp, acknowledged)
                           VALUES (?,?,?,?,?,?,?,?,?)""",
                        (
                            cycle_id,
                            a.get("id", ""),
                            a.get("type", ""),
                            a.get("severity", "INFO"),
                            a.get("title", ""),
                            a.get("description", ""),
                            a.get("recommendation", ""),
                            a.get("timestamp", ts),
                            1 if a.get("acknowledged") else 0,
                        ),
                    )

                # 4. Devices (APs)
                for net in networks:
                    cur.execute(
                        """INSERT INTO devices
                           (cycle_id, mac, device_type, ssid, channel,
                            encryption, signal, is_known, extra)
                           VALUES (?,?,?,?,?,?,?,?,?)""",
                        (
                            cycle_id,
                            net.get("bssid", net.get("mac", "")),
                            "ap",
                            net.get("ssid", net.get("essid", "")),
                            str(net.get("channel", "")),
                            net.get("encryption", net.get("privacy", "")),
                            str(net.get("signal", net.get("power", ""))),
                            1 if net.get("is_known") else 0,
                            json.dumps(
                                {
                                    k: v
                                    for k, v in net.items()
                                    if k
                                    not in (
                                        "bssid",
                                        "mac",
                                        "ssid",
                                        "essid",
                                        "channel",
                                        "encryption",
                                        "privacy",
                                        "signal",
                                        "power",
                                        "is_known",
                                    )
                                },
                                default=str,
                            ),
                        ),
                    )

                # 5. Clients
                for cli in clients:
                    cur.execute(
                        """INSERT INTO devices
                           (cycle_id, mac, device_type, ssid, channel,
                            encryption, signal, is_known, extra)
                           VALUES (?,?,?,?,?,?,?,?,?)""",
                        (
                            cycle_id,
                            cli.get("client_mac", cli.get("mac", "")),
                            "client",
                            "",
                            "",
                            "",
                            str(cli.get("signal", "")),
                            0,
                            json.dumps(cli, default=str),
                        ),
                    )

                # 6. Encryption snapshot
                for protocol, count in encryption_counts.items():
                    cur.execute(
                        "INSERT INTO encryption_snap (cycle_id, protocol, count) VALUES (?,?,?)",
                        (cycle_id, protocol, count),
                    )

                conn.commit()
                logger.debug(
                    f"Cycle #{cycle_num} persisted (id={cycle_id}, "
                    f"{len(findings)} findings, {len(new_alerts)} alerts, "
                    f"{len(networks)} APs, {len(clients)} clients)"
                )
                return cycle_id

            except Exception as e:
                conn.rollback()
                logger.error(f"Failed to persist cycle #{cycle_num}: {e}")
                raise

    # ------------------------------------------------------------------ #
    # READ: Historical queries
    # ------------------------------------------------------------------ #
    def get_total_stats(self) -> Dict[str, Any]:
        """Aggregate statistics across ALL stored cycles."""
        with self._cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM cycles")
            total_cycles = cur.fetchone()[0]

            cur.execute("SELECT COUNT(*) FROM findings")
            total_findings = cur.fetchone()[0]

            cur.execute("SELECT COUNT(*) FROM alerts")
            total_alerts = cur.fetchone()[0]

            cur.execute("SELECT COUNT(DISTINCT mac) FROM devices WHERE device_type='ap'")
            unique_aps = cur.fetchone()[0]

            cur.execute("SELECT COUNT(DISTINCT mac) FROM devices WHERE device_type='client'")
            unique_clients = cur.fetchone()[0]

            cur.execute(
                "SELECT risk_level, COUNT(*) FROM cycles GROUP BY risk_level ORDER BY COUNT(*) DESC"
            )
            risk_distribution = {row[0]: row[1] for row in cur.fetchall()}

            cur.execute(
                "SELECT severity, COUNT(*) FROM findings GROUP BY severity ORDER BY COUNT(*) DESC"
            )
            severity_distribution = {row[0]: row[1] for row in cur.fetchall()}

            cur.execute(
                "SELECT type, COUNT(*) FROM findings GROUP BY type ORDER BY COUNT(*) DESC LIMIT 10"
            )
            top_finding_types = {row[0]: row[1] for row in cur.fetchall()}

            cur.execute("SELECT MIN(timestamp), MAX(timestamp) FROM cycles")
            row = cur.fetchone()
            first_seen = row[0]
            last_seen = row[1]

            cur.execute("SELECT AVG(analysis_duration) FROM cycles")
            avg_duration = cur.fetchone()[0] or 0

            cur.execute("SELECT SUM(llm_used), COUNT(*) FROM cycles")
            row = cur.fetchone()
            llm_cycles = row[0] or 0
            total_c = row[1] or 1

            cur.execute("SELECT AVG(findings_count) FROM cycles")
            avg_findings = cur.fetchone()[0] or 0

            cur.execute("SELECT MAX(findings_count) FROM cycles")
            max_findings = cur.fetchone()[0] or 0

            cur.execute("SELECT AVG(anomalies_count) FROM cycles")
            avg_anomalies = cur.fetchone()[0] or 0

        return {
            "total_cycles": total_cycles,
            "total_findings": total_findings,
            "total_alerts": total_alerts,
            "unique_aps": unique_aps,
            "unique_clients": unique_clients,
            "risk_distribution": risk_distribution,
            "severity_distribution": severity_distribution,
            "top_finding_types": top_finding_types,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "avg_duration": round(avg_duration, 2),
            "llm_usage_pct": round(llm_cycles / total_c * 100, 1),
            "avg_findings_per_cycle": round(avg_findings, 1),
            "max_findings_in_cycle": max_findings,
            "avg_anomalies_per_cycle": round(avg_anomalies, 1),
        }

    def get_cycle_history(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get cycle-level trend data (for charts)."""
        with self._cursor() as cur:
            cur.execute(
                """SELECT cycle_num, timestamp, risk_level, findings_count,
                          anomalies_count, alerts_count, analysis_duration,
                          llm_used
                   FROM cycles ORDER BY id DESC LIMIT ?""",
                (limit,),
            )
            rows = cur.fetchall()
        return [dict(r) for r in reversed(rows)]

    def get_severity_over_time(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Get findings severity breakdown per cycle."""
        with self._cursor() as cur:
            cur.execute(
                "SELECT id, cycle_num FROM cycles ORDER BY id DESC LIMIT ?",
                (limit,),
            )
            cycles = list(reversed(cur.fetchall()))

            result = []
            for cyc in cycles:
                cur.execute(
                    """SELECT severity, COUNT(*) FROM findings
                       WHERE cycle_id=? GROUP BY severity""",
                    (cyc[0],),
                )
                counts = {row[0]: row[1] for row in cur.fetchall()}
                result.append(
                    {
                        "cycle": cyc[1],
                        "CRITICAL": counts.get("CRITICAL", 0),
                        "HIGH": counts.get("HIGH", 0),
                        "MEDIUM": counts.get("MEDIUM", 0),
                        "LOW": counts.get("LOW", 0),
                    }
                )
        return result

    def get_encryption_over_time(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Encryption protocol distribution over cycles."""
        with self._cursor() as cur:
            cur.execute(
                "SELECT id, cycle_num FROM cycles ORDER BY id DESC LIMIT ?",
                (limit,),
            )
            cycles = list(reversed(cur.fetchall()))

            result = []
            for cyc in cycles:
                cur.execute(
                    "SELECT protocol, count FROM encryption_snap WHERE cycle_id=?",
                    (cyc[0],),
                )
                counts = {row[0]: row[1] for row in cur.fetchall()}
                counts["cycle"] = cyc[1]
                result.append(counts)
        return result

    def get_unique_devices_over_time(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Unique AP and client counts per cycle."""
        with self._cursor() as cur:
            cur.execute(
                "SELECT id, cycle_num FROM cycles ORDER BY id DESC LIMIT ?",
                (limit,),
            )
            cycles = list(reversed(cur.fetchall()))

            result = []
            for cyc in cycles:
                cur.execute(
                    """SELECT device_type, COUNT(DISTINCT mac)
                       FROM devices WHERE cycle_id=?
                       GROUP BY device_type""",
                    (cyc[0],),
                )
                counts = {row[0]: row[1] for row in cur.fetchall()}
                result.append(
                    {
                        "cycle": cyc[1],
                        "aps": counts.get("ap", 0),
                        "clients": counts.get("client", 0),
                    }
                )
        return result

    def get_top_devices(self, limit: int = 20) -> List[Dict[str, Any]]:
        """Most frequently seen APs across all cycles."""
        with self._cursor() as cur:
            cur.execute(
                """SELECT mac, ssid, encryption, signal, is_known,
                          COUNT(*) as seen_count,
                          MIN(c.timestamp) as first_seen,
                          MAX(c.timestamp) as last_seen
                   FROM devices d
                   JOIN cycles c ON c.id = d.cycle_id
                   WHERE d.device_type = 'ap' AND d.mac != ''
                   GROUP BY d.mac
                   ORDER BY seen_count DESC
                   LIMIT ?""",
                (limit,),
            )
            return [dict(r) for r in cur.fetchall()]

    def get_alert_history(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get all historical alerts."""
        with self._cursor() as cur:
            cur.execute(
                """SELECT a.*, c.cycle_num
                   FROM alerts a
                   JOIN cycles c ON c.id = a.cycle_id
                   ORDER BY a.id DESC LIMIT ?""",
                (limit,),
            )
            return [dict(r) for r in cur.fetchall()]

    def get_risk_timeline(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Risk level over time with timestamps."""
        with self._cursor() as cur:
            cur.execute(
                """SELECT cycle_num, timestamp, risk_level,
                          findings_count, anomalies_count
                   FROM cycles ORDER BY id DESC LIMIT ?""",
                (limit,),
            )
            return [dict(r) for r in reversed(cur.fetchall())]

    def get_finding_type_trend(self, limit: int = 30) -> List[Dict[str, Any]]:
        """How finding types change over time."""
        with self._cursor() as cur:
            cur.execute(
                "SELECT id, cycle_num FROM cycles ORDER BY id DESC LIMIT ?",
                (limit,),
            )
            cycles = list(reversed(cur.fetchall()))

            # Get top 8 finding types overall
            cur.execute(
                "SELECT type, COUNT(*) FROM findings GROUP BY type ORDER BY COUNT(*) DESC LIMIT 8"
            )
            top_types = [row[0] for row in cur.fetchall()]

            result = []
            for cyc in cycles:
                entry = {"cycle": cyc[1]}
                for ftype in top_types:
                    cur.execute(
                        "SELECT COUNT(*) FROM findings WHERE cycle_id=? AND type=?",
                        (cyc[0], ftype),
                    )
                    entry[ftype] = cur.fetchone()[0]
                result.append(entry)

        return {"types": top_types, "data": result}

    def get_session_summaries(self) -> List[Dict[str, Any]]:
        """
        Group cycles into sessions (gaps > 5 min = new session).
        Returns per-session summary.
        """
        with self._cursor() as cur:
            cur.execute(
                "SELECT id, cycle_num, timestamp, risk_level, findings_count, anomalies_count, alerts_count "
                "FROM cycles ORDER BY id"
            )
            rows = cur.fetchall()

        if not rows:
            return []

        sessions = []
        current: Dict[str, Any] = {
            "start": rows[0]["timestamp"],
            "end": rows[0]["timestamp"],
            "cycles": 0,
            "findings": 0,
            "anomalies": 0,
            "alerts": 0,
            "risk_levels": [],
        }
        prev_ts = datetime.fromisoformat(rows[0]["timestamp"])

        for row in rows:
            ts = datetime.fromisoformat(row["timestamp"])
            gap = (ts - prev_ts).total_seconds()

            if gap > 300:  # 5 min gap = new session
                current["end"] = prev_ts.isoformat()
                current["dominant_risk"] = max(
                    set(current["risk_levels"]),
                    key=current["risk_levels"].count,
                ) if current["risk_levels"] else "UNKNOWN"
                del current["risk_levels"]
                sessions.append(current)
                current = {
                    "start": row["timestamp"],
                    "end": row["timestamp"],
                    "cycles": 0,
                    "findings": 0,
                    "anomalies": 0,
                    "alerts": 0,
                    "risk_levels": [],
                }

            current["cycles"] += 1
            current["findings"] += row["findings_count"]
            current["anomalies"] += row["anomalies_count"]
            current["alerts"] += row["alerts_count"]
            current["risk_levels"].append(row["risk_level"])
            prev_ts = ts

        # Final session
        current["end"] = prev_ts.isoformat()
        current["dominant_risk"] = max(
            set(current["risk_levels"]),
            key=current["risk_levels"].count,
        ) if current["risk_levels"] else "UNKNOWN"
        del current["risk_levels"]
        sessions.append(current)

        return sessions

    def get_db_info(self) -> Dict[str, Any]:
        """Database file info."""
        size_bytes = os.path.getsize(self._db_path) if os.path.exists(self._db_path) else 0
        return {
            "path": self._db_path,
            "size_bytes": size_bytes,
            "size_human": self._human_size(size_bytes),
            "version": self.DB_VERSION,
        }

# ------------------------------------------------------------------ #
    # WRITE/UPDATE: Response Actions
    # ------------------------------------------------------------------ #
    def save_action(self, action: Dict[str, Any]) -> None:
        """Persist a new response action."""
        with self._write_lock:
            conn = self._get_conn()
            conn.execute(
                """INSERT OR REPLACE INTO response_actions
                   (action_id, action_type, target, description, severity,
                    status, requires_approval, finding_type, finding_title,
                    finding_bssid, finding_ssid, result, execution_log,
                    created_at, executed_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    action.get("id", ""),
                    action.get("action_type", ""),
                    action.get("target", ""),
                    action.get("description", ""),
                    action.get("severity", "INFO"),
                    action.get("status", "pending"),
                    1 if action.get("requires_approval") else 0,
                    action.get("finding_type", ""),
                    action.get("finding_title", ""),
                    action.get("finding_bssid", ""),
                    action.get("finding_ssid", ""),
                    action.get("result", ""),
                    json.dumps(action.get("execution_log", [])),
                    action.get("created_at", datetime.now().isoformat()),
                    action.get("executed_at"),
                ),
            )
            conn.commit()

    def update_action(self, action_id: str, status: str, result: str = "") -> None:
        """Update an existing response action status."""
        with self._write_lock:
            conn = self._get_conn()
            conn.execute(
                """UPDATE response_actions
                   SET status=?, result=?, executed_at=?
                   WHERE action_id=?""",
                (status, result, datetime.now().isoformat(), action_id),
            )
            conn.commit()

    def get_action_history(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get all response actions (newest first)."""
        with self._cursor() as cur:
            cur.execute(
                "SELECT * FROM response_actions ORDER BY id DESC LIMIT ?",
                (limit,),
            )
            return [dict(r) for r in cur.fetchall()]

    def get_action_stats(self) -> Dict[str, Any]:
        """Get aggregate action statistics."""
        with self._cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM response_actions")
            total = cur.fetchone()[0]

            cur.execute("SELECT status, COUNT(*) FROM response_actions GROUP BY status")
            by_status = {row[0]: row[1] for row in cur.fetchall()}

            cur.execute("SELECT action_type, COUNT(*) FROM response_actions GROUP BY action_type ORDER BY COUNT(*) DESC")
            by_type = {row[0]: row[1] for row in cur.fetchall()}

            return {
                "total_actions": total,
                "by_status": by_status,
                "by_type": by_type,
            }

    # ------------------------------------------------------------------ #
    # Natural Language Query: execute read-only SQL
    # ------------------------------------------------------------------ #
    def execute_readonly_query(self, sql: str) -> Dict[str, Any]:
        """
        Execute a read-only SQL query (for the NL query interface).
        Returns the result rows and column names.
        Rejects any write operations.
        """
        # Security: reject writes
        sql_upper = sql.strip().upper()
        forbidden = ["INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE",
                      "REPLACE", "ATTACH", "DETACH", "PRAGMA", "VACUUM", "REINDEX"]
        for word in forbidden:
            if sql_upper.startswith(word) or f" {word} " in sql_upper:
                return {"error": f"Write operation '{word}' not allowed", "rows": [], "columns": []}

        try:
            conn = self._get_conn()
            cur = conn.cursor()
            cur.execute(sql)
            columns = [desc[0] for desc in cur.description] if cur.description else []
            raw_rows = cur.fetchall()
            # Return rows as list-of-dicts for JSON serialisation
            rows = [{columns[i]: row[i] for i in range(len(columns))} for row in raw_rows]
            cur.close()
            return {"columns": columns, "rows": rows[:500], "total": len(raw_rows)}
        except Exception as e:
            return {"error": str(e), "rows": [], "columns": []}

    # ------------------------------------------------------------------ #
    # Chat History CRUD
    # ------------------------------------------------------------------ #
    def create_chat_session(self, session_id: str, title: str = "New Chat") -> None:
        now = datetime.utcnow().isoformat()
        with self._write_lock:
            with self._cursor(commit=True) as cur:
                cur.execute(
                    "INSERT OR IGNORE INTO chat_sessions(id, title, created_at, updated_at) VALUES(?,?,?,?)",
                    (session_id, title, now, now),
                )

    def save_chat_message(self, session_id: str, role: str, content: str,
                          sql_query: str = "", data_json: str = "{}",
                          chart_type: str = "") -> int:
        now = datetime.utcnow().isoformat()
        with self._write_lock:
            with self._cursor(commit=True) as cur:
                cur.execute(
                    """INSERT INTO chat_messages
                       (session_id, role, content, sql_query, data_json, chart_type, timestamp)
                       VALUES(?,?,?,?,?,?,?)""",
                    (session_id, role, content, sql_query, data_json, chart_type, now),
                )
                msg_id = cur.lastrowid
                cur.execute(
                    "UPDATE chat_sessions SET updated_at=? WHERE id=?",
                    (now, session_id),
                )
                return msg_id

    def update_session_title(self, session_id: str, title: str) -> None:
        with self._write_lock:
            with self._cursor(commit=True) as cur:
                cur.execute(
                    "UPDATE chat_sessions SET title=? WHERE id=?",
                    (title, session_id),
                )

    def get_chat_sessions(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._cursor() as cur:
            cur.execute(
                """SELECT s.id, s.title, s.created_at, s.updated_at,
                          (SELECT COUNT(*) FROM chat_messages WHERE session_id=s.id) as msg_count
                   FROM chat_sessions s ORDER BY s.updated_at DESC LIMIT ?""",
                (limit,),
            )
            return [dict(r) for r in cur.fetchall()]

    def get_chat_messages(self, session_id: str) -> List[Dict[str, Any]]:
        with self._cursor() as cur:
            cur.execute(
                """SELECT id, role, content, sql_query, data_json, chart_type, timestamp
                   FROM chat_messages WHERE session_id=? ORDER BY id ASC""",
                (session_id,),
            )
            return [dict(r) for r in cur.fetchall()]

    def delete_chat_session(self, session_id: str) -> None:
        with self._write_lock:
            with self._cursor(commit=True) as cur:
                cur.execute("DELETE FROM chat_messages WHERE session_id=?", (session_id,))
                cur.execute("DELETE FROM chat_sessions WHERE id=?", (session_id,))

    def get_schema_description(self) -> str:
        """
        Return a human-readable description of the database schema
        for the NL query LLM prompt.
        """
        return """SQLite Database Schema for WirelessGuard AI:

TABLE cycles (
  id INTEGER PK, cycle_num INTEGER, timestamp TEXT,
  risk_level TEXT (LOW/MEDIUM/HIGH/CRITICAL),
  findings_count INTEGER, anomalies_count INTEGER, alerts_count INTEGER,
  executive_summary TEXT, ai_insights TEXT,
  llm_used INTEGER (0/1), analysis_duration REAL, raw_json TEXT
)

TABLE findings (
  id INTEGER PK, cycle_id INTEGER FK→cycles,
  severity TEXT (CRITICAL/HIGH/MEDIUM/LOW/INFO),
  type TEXT, title TEXT, description TEXT, recommendation TEXT,
  bssid TEXT, ssid TEXT, evidence TEXT (JSON)
)

TABLE alerts (
  id INTEGER PK, cycle_id INTEGER FK→cycles,
  alert_uid TEXT, alert_type TEXT, severity TEXT, title TEXT,
  description TEXT, recommendation TEXT, timestamp TEXT,
  acknowledged INTEGER (0/1)
)

TABLE devices (
  id INTEGER PK, cycle_id INTEGER FK→cycles,
  mac TEXT, device_type TEXT (ap/client),
  ssid TEXT, channel TEXT, encryption TEXT, signal TEXT,
  is_known INTEGER (0/1), extra TEXT (JSON)
)

TABLE encryption_snap (
  id INTEGER PK, cycle_id INTEGER FK→cycles,
  protocol TEXT, count INTEGER
)

TABLE response_actions (
  id INTEGER PK, action_id TEXT UNIQUE, action_type TEXT,
  target TEXT, description TEXT, severity TEXT,
  status TEXT (pending/approved/executing/completed/failed/denied/auto),
  requires_approval INTEGER, finding_type TEXT, finding_title TEXT,
  finding_bssid TEXT, finding_ssid TEXT, result TEXT,
  execution_log TEXT (JSON), created_at TEXT, executed_at TEXT
)

TABLE meta (key TEXT PK, value TEXT)

Common queries users might ask:
- How many rogue APs were detected?
- What are the most common finding types?
- Show me all critical findings
- Which devices have weak encryption?
- What is the risk level trend?
- How many deauth attacks occurred?
- What actions were auto-resolved?
"""

    @staticmethod
    def _human_size(size: int) -> str:
        for unit in ("B", "KB", "MB", "GB"):
            if size < 1024:
                return f"{size:.1f} {unit}"
            size /= 1024
        return f"{size:.1f} TB"
    
