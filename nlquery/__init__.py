"""
WirelessGuard AI - Natural Language Query Interface
Translates natural language questions into SQL via Gemini,
executes against the SQLite database, and returns structured answers.
Supports multi-turn conversation memory within a chat session.
"""

import json
import logging
import os
import re
from datetime import datetime
from typing import Any, Dict, List, Optional

logger = logging.getLogger("wirelessguard.nlquery")


class NLQueryEngine:
    """
    Natural Language → SQL → Answer pipeline with session memory.
    Uses Gemini to translate questions, executes read-only SQL,
    then uses Gemini again to produce a human-readable answer.
    Maintains conversation context across multiple turns in a session.
    """

    # Maximum number of previous turns to include in context
    MAX_HISTORY_TURNS = 20
    # Maximum characters of history context to prevent token overflow
    MAX_HISTORY_CHARS = 6000

    def __init__(self, db):
        self.db = db
        self._client = None
        self._model = "gemini-2.0-flash"
        self._init_client()

    def _init_client(self):
        """Initialize the Gemini client."""
        api_key = os.environ.get("GEMINI_API_KEY", "")
        if not api_key:
            logger.warning("GEMINI_API_KEY not set — NL query unavailable")
            return
        try:
            from google import genai
            self._client = genai.Client(api_key=api_key)
            logger.info("NL Query engine initialized with Gemini")
        except Exception as e:
            logger.error(f"NL Query engine init failed: {e}")

    def is_available(self) -> bool:
        return self._client is not None

    def query(self, question: str, chat_history: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        """
        Process a natural language question with session memory.

        Args:
            question: The current user question.
            chat_history: List of previous messages in this session.
                Each dict has: role, content, sql_query, data_json, chart_type

        Returns: {question, sql, answer, data: {columns, rows}, chart_hint, error}
        """
        empty_result = {"columns": [], "rows": []}

        if not self._client:
            return {
                "question": question,
                "sql": "",
                "answer": "NL Query engine not available — check GEMINI_API_KEY",
                "data": empty_result,
                "chart_hint": "",
                "error": "LLM not available",
            }

        # Build conversation context from history
        history_context = self._build_history_context(chat_history)

        try:
            # Step 0: LLM pre-layer — classify intent into one of 6 classes
            intent = self._classify_intent(question, history_context)
            logger.info(f"Intent classified as: {intent} for question: {question[:60]}")

            # ---- Route by intent ----

            if intent in ("greeting", "general", "explanation", "how_to"):
                answer = self._handle_conversation(question, intent, history_context)
                return {
                    "question": question,
                    "sql": "",
                    "answer": answer,
                    "data": empty_result,
                    "chart_hint": "",
                    "total_rows": 0,
                    "error": None,
                }

            if intent == "analysis":
                return self._handle_analysis(question, history_context)

            # intent == "data_query" — full SQL pipeline

            # Step 1: Generate SQL from question
            sql = self._generate_sql(question, history_context)
            if not sql:
                answer = self._handle_conversation(question, "general", history_context)
                return {
                    "question": question,
                    "sql": "",
                    "answer": answer,
                    "data": empty_result,
                    "chart_hint": "",
                    "total_rows": 0,
                    "error": None,
                }

            # Step 2: Execute the SQL
            result = self.db.execute_readonly_query(sql)
            if result.get("error"):
                sql = self._fix_sql(question, sql, result["error"], history_context)
                if sql:
                    result = self.db.execute_readonly_query(sql)

            if result.get("error"):
                return {
                    "question": question,
                    "sql": sql,
                    "answer": f"Query error: {result['error']}",
                    "data": empty_result,
                    "chart_hint": "",
                    "error": result["error"],
                }

            # Step 3: Generate human-readable answer
            answer = self._generate_answer(question, sql, result, history_context)

            # Step 4: Infer best chart type from data shape
            chart_hint = self._infer_chart_type(question, result)

            return {
                "question": question,
                "sql": sql,
                "answer": answer,
                "data": {
                    "columns": result.get("columns", []),
                    "rows": result.get("rows", [])[:100],
                },
                "chart_hint": chart_hint,
                "total_rows": result.get("total", 0),
                "error": None,
            }

        except Exception as e:
            logger.error(f"NL query failed: {e}")
            return {
                "question": question,
                "sql": "",
                "answer": f"An error occurred: {str(e)}",
                "data": empty_result,
                "chart_hint": "",
                "error": str(e),
            }

    # ---- Conversation Memory ----

    def _build_history_context(self, chat_history: Optional[List[Dict[str, Any]]]) -> str:
        """
        Build a compact conversation context string from chat history.
        Includes user questions, assistant answers, and key data summaries.
        Truncates to stay within token budget.
        """
        if not chat_history:
            return ""

        # Take the most recent turns (limit by MAX_HISTORY_TURNS)
        recent = chat_history[-(self.MAX_HISTORY_TURNS * 2):]

        parts = []
        for msg in recent:
            role = msg.get("role", "")
            content = msg.get("content", "")

            if role == "user":
                parts.append(f"USER: {content}")
            elif role == "assistant":
                answer_summary = content[:500] if len(content) > 500 else content

                sql = msg.get("sql_query", "")
                data_json_str = msg.get("data_json", "{}")

                extras = []
                if sql:
                    extras.append(f"[SQL: {sql}]")

                try:
                    data = json.loads(data_json_str) if isinstance(data_json_str, str) else data_json_str
                    rows = data.get("rows", [])
                    cols = data.get("columns", [])
                    if rows and cols:
                        row_preview = rows[:5]
                        extras.append(f"[Data: {cols} → {row_preview}]")
                except Exception:
                    pass

                extra_str = " ".join(extras)
                parts.append(f"ASSISTANT: {answer_summary}" + (f"\n{extra_str}" if extra_str else ""))

        context = "\n".join(parts)

        # Truncate to MAX_HISTORY_CHARS
        if len(context) > self.MAX_HISTORY_CHARS:
            context = context[-self.MAX_HISTORY_CHARS:]
            nl_pos = context.find("\n")
            if nl_pos > 0:
                context = context[nl_pos + 1:]

        return context

    # ---- LLM Pre-Layer: Intent Classification ----

    # Predefined intent classes with descriptions (used in the LLM prompt)
    INTENT_CLASSES = {
        "greeting":    "Simple greetings, pleasantries, thanks, goodbye (e.g. 'hi', 'thanks', 'bye')",
        "data_query":  "Wants specific numbers, lists, counts, or statistics FROM the monitoring database "
                       "(e.g. 'how many rogue APs?', 'list devices with weak encryption', 'show alerts')",
        "analysis":    "Wants a security assessment, risk analysis, threat summary, or actionable "
                       "recommendations based on REAL data in the system (e.g. 'analyze my network security', "
                       "'give me a risk assessment', 'what should I worry about?')",
        "explanation": "Wants a concept, definition, or educational explanation about cybersecurity, "
                       "networking, protocols, or attack types — NOT about our specific data "
                       "(e.g. 'what is a rogue AP?', 'explain WPA3', 'difference between WPA2 and WPA3')",
        "how_to":      "Wants instructions, steps, or a guide on how to do something "
                       "(e.g. 'how to secure my wifi?', 'how do I set up Kismet?', 'steps to detect evil twins')",
        "general":     "Any other conversation — opinions, comparisons, open-ended chat, or anything "
                       "that doesn't fit the above classes",
    }

    def _classify_intent(self, question: str, history_context: str = "") -> str:
        """
        LLM pre-layer: classify the user's question into one of 6 intent classes.
        Uses conversation history to resolve ambiguous references like "show me more",
        "what about that?", etc.
        Falls back to 'general' on error so the chat never breaks.
        """
        q = question.strip()

        # Fast-path: ultra-short messages that are obviously greetings (skip LLM call)
        # But only if there's no conversation history (follow-ups like "ok" may not be greetings)
        q_lower = q.lower().rstrip("!?.,;: ")
        trivial_greetings = {
            "hi", "hello", "hey", "yo", "sup", "hola", "howdy", "hii", "hiii",
            "good morning", "good afternoon", "good evening", "good night",
        }
        if q_lower in trivial_greetings and not history_context:
            return "greeting"

        # Build the classification prompt with all intent classes
        classes_desc = "\n".join(
            f"  {name}: {desc}" for name, desc in self.INTENT_CLASSES.items()
        )

        history_block = ""
        if history_context:
            history_block = f"""\nCONVERSATION HISTORY (use this to understand context, pronouns, and follow-up questions):
{history_context}
"""

        prompt = f"""You are an intent classification layer for WirelessGuard AI, a wireless network security monitoring chatbot.

Classify the user's LATEST message into EXACTLY ONE of these intent classes:

{classes_desc}

IMPORTANT RULES:
- If the user asks about a concept (what is X, explain Y, how does Z work) → explanation
- If the user asks for data/stats/counts from OUR system → data_query
- If the user asks to analyze/assess/evaluate the network using real data → analysis
- If the user asks how to DO something (steps, guide) → how_to
- Greetings and short pleasantries → greeting
- If the user is following up on previous data results ("show more", "what about X", "break that down") → data_query
- If the user is continuing a conversation topic → same class as the context suggests
- Everything else → general
{history_block}
Reply with EXACTLY ONE WORD — the class name, nothing else.

User's LATEST message: "{q}"

Class:"""

        try:
            from google.genai import types
            response = self._client.models.generate_content(
                model=self._model,
                contents=prompt,
                config=types.GenerateContentConfig(
                    temperature=0.0,
                    max_output_tokens=10,
                ),
            )
            result = response.text.strip().lower().split()[0] if response.text else "general"
            # Validate it's one of our known classes
            if result in self.INTENT_CLASSES:
                return result
            # Fuzzy match (e.g. LLM returned "data" instead of "data_query")
            if "data" in result:
                return "data_query"
            if "greet" in result:
                return "greeting"
            if "explain" in result:
                return "explanation"
            if "how" in result:
                return "how_to"
            if "analy" in result:
                return "analysis"
            logger.warning(f"Unknown intent class '{result}', defaulting to general")
            return "general"
        except Exception as e:
            logger.warning(f"Intent classification LLM call failed: {e}")
            return "general"

    # ---- Conversational Handlers (non-SQL) ----

    def _handle_conversation(self, question: str, intent: str, history_context: str = "") -> str:
        """Handle greeting, explanation, how_to, and general conversation intents with memory."""

        # For greetings without history, craft a warm response
        if intent == "greeting" and not history_context:
            greeting_prompt = (
                "You are WirelessGuard AI, a friendly wireless network security monitoring assistant. "
                "The user just greeted you. Respond warmly in 1-2 sentences, mention you can help with "
                "network security analysis, querying monitoring data, or answering security questions. "
                f"User said: \"{question}\"\nResponse:"
            )
            try:
                from google.genai import types
                resp = self._client.models.generate_content(
                    model=self._model,
                    contents=greeting_prompt,
                    config=types.GenerateContentConfig(temperature=0.7, max_output_tokens=150),
                )
                return resp.text.strip()
            except Exception:
                return ("Hey there! I'm WirelessGuard AI, your wireless network security assistant. "
                        "Ask me anything — from querying your network data to explaining security concepts!")

        # For everything else (or greetings mid-conversation) — full conversational LLM call
        schema = self.db.get_schema_description()
        stats_context = self._get_quick_stats()

        # Tailor the system instruction based on intent
        intent_guidance = {
            "explanation": (
                "The user wants a concept explained. Provide a clear, educational explanation "
                "about the topic. Use bullet points and bold text for key terms. "
                "If relevant to wireless security, mention how it relates to network monitoring."
            ),
            "how_to": (
                "The user wants step-by-step instructions. Provide a clear, numbered guide. "
                "Include security best practices. If the steps involve tools we integrate with "
                "(Kismet, Wireshark, Aircrack-ng), mention relevant tips."
            ),
            "general": (
                "The user is having a general conversation. Respond naturally and helpfully. "
                "If the topic relates to security, share your expertise. "
                "If they seem to want data, suggest they ask a data-specific question."
            ),
        }
        guidance = intent_guidance.get(intent, intent_guidance["general"])

        history_block = ""
        if history_context:
            history_block = f"""\nCONVERSATION HISTORY (maintain context, remember what was discussed, resolve pronouns like 'it', 'that', 'those'):
{history_context}
"""

        prompt = f"""You are WirelessGuard AI, an expert wireless network security monitoring assistant.
You are friendly, professional, and deeply knowledgeable about:
- Wireless security (802.11, WPA/WPA2/WPA3, EAP, RADIUS)
- Network attacks (deauthentication, evil twins, rogue APs, MITM, KRACK, PMKID)
- Monitoring tools (Kismet, Wireshark/tshark, Aircrack-ng suite, airodump-ng)
- Network defense (IDS/IPS, segmentation, certificate pinning, WPA3-Enterprise)
- General cybersecurity concepts and best practices

{guidance}

You are running the WirelessGuard AI monitoring system that collects data from Kismet, tshark, and airodump-ng.
{stats_context}

The system database schema (for reference if user asks what data is available):
{schema}
{history_block}
Use **bold** for key terms, - for bullet points, numbered lists for steps.
Keep responses conversational, helpful, and concise (2-5 paragraphs unless more detail is needed).
If the user is following up on something from the conversation history, reference what was discussed before and build upon it.

USER'S LATEST MESSAGE: {question}

RESPONSE:"""

        try:
            from google.genai import types
            response = self._client.models.generate_content(
                model=self._model,
                contents=prompt,
                config=types.GenerateContentConfig(
                    temperature=0.7,
                    max_output_tokens=1000,
                ),
            )
            return response.text.strip()
        except Exception as e:
            logger.error(f"Conversation handling failed: {e}")
            return ("I'm WirelessGuard AI, your wireless network security assistant. "
                    "I can help you analyze network data, explain security concepts, "
                    "or guide you through security tasks. Try asking something specific!")

    def _handle_analysis(self, question: str, history_context: str = "") -> Dict[str, Any]:
        """
        Hybrid analysis handler — pulls real data from the DB, then uses LLM
        to produce an expert security analysis with actionable insights.
        Uses conversation history for follow-up analysis requests.
        Returns the full query response dict (may include data + chart).
        """
        empty_result = {"columns": [], "rows": []}

        # Pull comprehensive data snapshots for the LLM to analyze
        data_context_parts = []

        analysis_queries = [
            ("Device Overview",
             "SELECT device_type, encryption, COUNT(*) as cnt FROM devices GROUP BY device_type, encryption ORDER BY cnt DESC LIMIT 20;"),
            ("Finding Breakdown",
             "SELECT type, severity, COUNT(*) as cnt FROM findings GROUP BY type, severity ORDER BY cnt DESC LIMIT 20;"),
            ("Recent Alerts",
             "SELECT severity, message, timestamp FROM alerts ORDER BY timestamp DESC LIMIT 10;"),
            ("Risk Level Trend",
             "SELECT risk_level, COUNT(*) as cnt FROM cycles GROUP BY risk_level ORDER BY cnt DESC;"),
            ("Encryption Distribution",
             "SELECT encryption, COUNT(*) as cnt FROM devices WHERE device_type='ap' GROUP BY encryption ORDER BY cnt DESC;"),
            ("Recent Cycle Stats",
             "SELECT risk_level, total_findings, total_devices, timestamp FROM cycles ORDER BY timestamp DESC LIMIT 5;"),
        ]

        main_data = None  # We'll use this for the chart hint
        for label, sql in analysis_queries:
            try:
                result = self.db.execute_readonly_query(sql)
                if result.get("rows"):
                    rows_str = "\n".join(str(r) for r in result["rows"][:15])
                    data_context_parts.append(f"--- {label} ---\n{rows_str}")
                    if main_data is None:
                        main_data = result
            except Exception:
                pass

        data_context = "\n\n".join(data_context_parts) if data_context_parts else "No data available yet."

        history_block = ""
        if history_context:
            history_block = f"""\nCONVERSATION HISTORY (the user may be following up on a previous analysis or question):
{history_context}
"""

        prompt = f"""You are WirelessGuard AI, a senior wireless network security analyst performing a thorough analysis.

Based on the REAL monitoring data below, provide a comprehensive security analysis addressing the user's request.

LIVE SYSTEM DATA:
{data_context}
{history_block}
INSTRUCTIONS:
- Identify the most critical security concerns from the actual data
- Quantify risks with real numbers from the data
- Provide specific, actionable recommendations
- Rate the overall network security posture (Critical / High Risk / Medium Risk / Low Risk / Secure)
- Use **bold** for critical findings, - for bullet points
- Structure your response with clear sections: Overview, Key Findings, Risk Assessment, Recommendations
- Be specific — reference actual counts, device types, encryption standards from the data
- If the user is following up on a previous conversation, build upon what was already discussed

USER'S LATEST REQUEST: {question}

ANALYSIS:"""

        try:
            from google.genai import types
            response = self._client.models.generate_content(
                model=self._model,
                contents=prompt,
                config=types.GenerateContentConfig(
                    temperature=0.4,
                    max_output_tokens=1500,
                ),
            )
            answer = response.text.strip()
        except Exception as e:
            logger.error(f"Analysis handler failed: {e}")
            answer = "Unable to generate analysis at this time. Please try again."

        # Try to provide a useful chart — use finding breakdown as default
        chart_data = empty_result
        chart_hint = ""
        chart_sql = ""
        try:
            chart_result = self.db.execute_readonly_query(
                "SELECT type, COUNT(*) as count FROM findings GROUP BY type ORDER BY count DESC LIMIT 10;"
            )
            if chart_result.get("rows") and len(chart_result["rows"]) >= 2:
                chart_data = {
                    "columns": chart_result.get("columns", []),
                    "rows": chart_result["rows"],
                }
                chart_hint = "bar"
                chart_sql = "SELECT type, COUNT(*) as count FROM findings GROUP BY type ORDER BY count DESC;"
        except Exception:
            pass

        return {
            "question": question,
            "sql": chart_sql,
            "answer": answer,
            "data": chart_data,
            "chart_hint": chart_hint,
            "total_rows": len(chart_data.get("rows", [])),
            "error": None,
        }

    def _get_quick_stats(self) -> str:
        """Gather quick system stats for conversational context."""
        try:
            d = self.db.execute_readonly_query("SELECT COUNT(DISTINCT mac) as c FROM devices;")
            f = self.db.execute_readonly_query("SELECT COUNT(*) as c FROM findings;")
            a = self.db.execute_readonly_query("SELECT COUNT(*) as c FROM alerts;")
            d_count = d["rows"][0].get("c", 0) if d.get("rows") else 0
            f_count = f["rows"][0].get("c", 0) if f.get("rows") else 0
            a_count = a["rows"][0].get("c", 0) if a.get("rows") else 0
            return f"\nCurrent system stats: {d_count} devices tracked, {f_count} findings recorded, {a_count} alerts generated."
        except Exception:
            return ""

    def _infer_chart_type(self, question: str, result: Dict[str, Any]) -> str:
        """Infer the best chart type for visualizing results."""
        columns = result.get("columns", [])
        rows = result.get("rows", [])
        q = question.lower()

        if not rows or len(rows) < 2:
            return ""

        # Check if there are numeric columns
        num_cols = []
        label_cols = []
        for col in columns:
            first_val = rows[0].get(col) if isinstance(rows[0], dict) else rows[0][columns.index(col)]
            if isinstance(first_val, (int, float)):
                num_cols.append(col)
            else:
                label_cols.append(col)

        if not num_cols:
            return ""

        # Keywords for specific chart types
        if any(w in q for w in ["trend", "over time", "timeline", "history", "change", "progress"]):
            return "line"
        if any(w in q for w in ["distribution", "breakdown", "proportion", "percentage", "split"]):
            return "doughnut" if len(rows) <= 8 else "bar"
        if any(w in q for w in ["compare", "comparison", "vs", "versus", "ranking", "top", "most", "least"]):
            return "bar"
        if any(w in q for w in ["count", "how many", "total"]) and label_cols:
            return "bar" if len(rows) > 5 else "doughnut"

        # Fallback heuristics
        if len(label_cols) >= 1 and len(num_cols) >= 1:
            if len(rows) <= 6:
                return "doughnut"
            return "bar"

        return ""

    def _generate_sql(self, question: str, history_context: str = "") -> str:
        """Use Gemini to convert natural language to SQL, with conversation context."""
        schema = self.db.get_schema_description()

        history_block = ""
        if history_context:
            history_block = f"""\nCONVERSATION HISTORY (use this to resolve references like 'those', 'that', 'them', 'it',
'the same', 'more details', 'break it down', 'filter by', etc.):
{history_context}
"""

        prompt = f"""You are a SQL expert for a wireless network security monitoring system.
Convert the user's LATEST question into a SQLite SELECT query.

RULES:
- Output ONLY the SQL query, nothing else. No explanations, no markdown.
- Only SELECT queries are allowed. Never use INSERT/UPDATE/DELETE/DROP.
- Use the exact table and column names from the schema.
- Limit results to 100 rows max unless the user asks for more.
- For aggregate questions, use COUNT, AVG, SUM, GROUP BY etc.
- Use proper JOINs when combining data from multiple tables.
- Handle case-insensitive text comparisons with UPPER() or LIKE.
- For time-based queries, timestamps are ISO 8601 format.
- If the user references previous results ("show more", "break that down", "filter those"),
  use the conversation history to understand what data they're referring to and build the appropriate query.

DATABASE SCHEMA:
{schema}
{history_block}
USER'S LATEST QUESTION: {question}

SQL QUERY:"""

        try:
            from google.genai import types
            response = self._client.models.generate_content(
                model=self._model,
                contents=prompt,
                config=types.GenerateContentConfig(
                    temperature=0.0,
                    max_output_tokens=500,
                ),
            )
            sql = response.text.strip()
            # Clean up: remove markdown code blocks if present
            sql = re.sub(r'^```(?:sql)?\s*', '', sql, flags=re.MULTILINE)
            sql = re.sub(r'```\s*$', '', sql, flags=re.MULTILINE)
            sql = sql.strip().rstrip(';') + ';' if sql.strip() else ''
            return sql
        except Exception as e:
            logger.error(f"SQL generation failed: {e}")
            return ""

    def _fix_sql(self, question: str, bad_sql: str, error: str, history_context: str = "") -> str:
        """Retry SQL generation with error feedback and conversation context."""
        schema = self.db.get_schema_description()

        history_block = ""
        if history_context:
            history_block = f"\nConversation context:\n{history_context}\n"

        prompt = f"""Fix this SQL query. The original question was: "{question}"

The SQL "{bad_sql}" produced this error: {error}
{history_block}
DATABASE SCHEMA:
{schema}

Output ONLY the corrected SQL query, nothing else:"""

        try:
            from google.genai import types
            response = self._client.models.generate_content(
                model=self._model,
                contents=prompt,
                config=types.GenerateContentConfig(
                    temperature=0.0,
                    max_output_tokens=500,
                ),
            )
            sql = response.text.strip()
            sql = re.sub(r'^```(?:sql)?\s*', '', sql, flags=re.MULTILINE)
            sql = re.sub(r'```\s*$', '', sql, flags=re.MULTILINE)
            sql = sql.strip().rstrip(';') + ';' if sql.strip() else ''
            return sql
        except Exception:
            return ""

    def _generate_answer(
        self, question: str, sql: str, result: Dict[str, Any], history_context: str = ""
    ) -> str:
        """Use Gemini to generate a natural language answer from query results, with conversation memory."""
        columns = result.get("columns", [])
        rows = result.get("rows", [])
        total = result.get("total", len(rows))

        # Build compact data representation
        if not rows:
            data_str = "No results found."
        elif len(rows) <= 20:
            data_str = f"Columns: {columns}\nRows ({total} total):\n"
            for row in rows:
                data_str += str(row) + "\n"
        else:
            data_str = f"Columns: {columns}\nShowing first 20 of {total} rows:\n"
            for row in rows[:20]:
                data_str += str(row) + "\n"

        history_block = ""
        if history_context:
            history_block = f"""\nCONVERSATION HISTORY (use to provide continuity — reference previous findings if relevant):
{history_context}
"""

        prompt = f"""You are a wireless network security analyst. Answer the user's question
based on the database query results below. Be concise, specific, and professional.
Include actual numbers and key findings. If the data shows security concerns, highlight them.
Do not mention SQL or databases in your answer. Respond as if you know this information directly.
If this is a follow-up question, connect your answer to what was previously discussed.
{history_block}
QUESTION: {question}
DATA: {data_str}

ANSWER:"""

        try:
            from google.genai import types
            response = self._client.models.generate_content(
                model=self._model,
                contents=prompt,
                config=types.GenerateContentConfig(
                    temperature=0.3,
                    max_output_tokens=500,
                ),
            )
            return response.text.strip()
        except Exception as e:
            # Fallback: return raw data summary
            if not rows:
                return "No results found for your query."
            return f"Found {total} results. Top result: {dict(zip(columns, rows[0]))}"
