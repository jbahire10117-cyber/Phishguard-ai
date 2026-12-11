"""
Flask REST API Server for PhishGuard AI - Cybersecurity Assistant Chatbot.
Provides web-based chat interface and API endpoints.
"""

import sys
import os
from pathlib import Path
from flask import Flask, request, jsonify, send_from_directory

# Ensure project root is in path
CURRENT_DIR = Path(__file__).resolve().parent
if str(CURRENT_DIR) not in sys.path:
    sys.path.insert(0, str(CURRENT_DIR))

from chatbot_engine import ChatbotEngine
from detector import URLDetector

app = Flask(__name__, static_folder="web_chat", static_url_path="")
detector = URLDetector()
engine = ChatbotEngine(detector)


@app.route("/")
def index():
    """Serve the web chat assistant interface."""
    return send_from_directory("web_chat", "index.html")


@app.route("/api/status", methods=["GET"])
def status():
    """Health check endpoint."""
    return jsonify({
        "status": "online",
        "service": "PhishGuard AI - Cybersecurity Assistant",
        "engine": "v2.5 Hybrid Heuristic & Threat Intelligence"
    })


@app.route("/api/chat/message", methods=["POST"])
def chat_message():
    """
    Process user input in conversational flow.
    JSON payload: {"session_id": "...", "message": "..."}
    """
    data = request.get_json(force=True) or {}
    session_id = data.get("session_id", "default_session")
    user_msg = data.get("message", "")

    result = engine.process_message(session_id, user_msg)
    result["session_id"] = session_id
    return jsonify(result)


@app.route("/api/chat/reset", methods=["POST"])
def chat_reset():
    """Reset the chat session back to Stage 1."""
    data = request.get_json(force=True) or {}
    session_id = data.get("session_id", "default_session")
    session = engine.get_or_create_session(session_id)
    session.reset()
    result = engine.process_message(session_id, "hello")
    result["session_id"] = session_id
    return jsonify(result)


@app.route("/api/chat/history", methods=["GET"])
def chat_history():
    """Get conversation history for a session."""
    session_id = request.args.get("session_id", "default_session")
    session = engine.get_or_create_session(session_id)
    return jsonify({
        "session_id": session_id,
        "history": session.history
    })


@app.route("/api/analyze", methods=["POST"])
def direct_analyze():
    """Direct URL scanning endpoint without conversational prompt."""
    data = request.get_json(force=True) or {}
    url = data.get("url", "")
    if not url:
        return jsonify({"error": "No URL provided"}), 400
    res = detector.analyze(url)
    return jsonify(res)


def run_server(port=5000):
    print("=" * 65)
    print("  🤖 PhishGuard AI – Cybersecurity Assistant Web Server")
    print(f"  Live at: http://127.0.0.1:{port}")
    print("=" * 65)
    app.run(host="127.0.0.1", port=port, debug=False)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    run_server(port)
