"""
PhishGuard AI - Conversational Cybersecurity Assistant Engine.
Implements the 5-stage interactive URL investigation and emergency Incident Response triage.
"""

import time
import uuid
from typing import Dict, Any, List, Optional
from datetime import datetime

from detector import URLDetector, extract_urls


# Conversation States
STATE_WELCOME = "WELCOME"
STATE_AWAITING_URL = "AWAITING_URL"
STATE_AWAITING_CHANNEL = "AWAITING_CHANNEL"
STATE_AWAITING_CLAIM = "AWAITING_CLAIM"
STATE_SHOW_RESULT = "SHOW_RESULT"
STATE_FOLLOW_UP = "FOLLOW_UP"

# Incident Response Triage States
STATE_INCIDENT_CLICKED = "INCIDENT_CLICKED"
STATE_INCIDENT_PASSWORD = "INCIDENT_PASSWORD"
STATE_INCIDENT_BANKING = "INCIDENT_BANKING"
STATE_INCIDENT_OTP = "INCIDENT_OTP"
STATE_INCIDENT_DOWNLOAD = "INCIDENT_DOWNLOAD"
STATE_INCIDENT_INSTALLED = "INCIDENT_INSTALLED"
STATE_INCIDENT_SUMMARY = "INCIDENT_SUMMARY"

# Learn States
STATE_LEARN_MENU = "LEARN_MENU"


class ChatSession:
    """Stores the context, state, and history for a conversation session."""

    def __init__(self, session_id: str):
        self.session_id = session_id
        self.state = STATE_WELCOME
        self.created_at = datetime.now()
        self.history: List[Dict[str, Any]] = []

        # Current investigation context
        self.current_url: Optional[str] = None
        self.source_channel: Optional[str] = None
        self.claim_type: Optional[str] = None
        self.last_analysis: Optional[Dict[str, Any]] = None

        # Incident response answers
        self.incident_answers = {
            "clicked": None,
            "entered_password": None,
            "entered_banking": None,
            "shared_otp": None,
            "downloaded_file": None,
            "installed_app": None
        }

    def reset(self):
        """Reset conversation session to welcome state."""
        self.state = STATE_WELCOME
        self.current_url = None
        self.source_channel = None
        self.claim_type = None
        self.last_analysis = None
        self.incident_answers = {
            "clicked": None,
            "entered_password": None,
            "entered_banking": None,
            "shared_otp": None,
            "downloaded_file": None,
            "installed_app": None
        }


class ChatbotEngine:
    """
    Main conversational agent managing user interaction,
    context-aware threat analysis, and incident response containment.
    """

    def __init__(self, detector: Optional[URLDetector] = None):
        self.detector = detector or URLDetector()
        self.sessions: Dict[str, ChatSession] = {}

    def get_or_create_session(self, session_id: Optional[str] = None) -> ChatSession:
        if not session_id or session_id not in self.sessions:
            s_id = session_id or str(uuid.uuid4())
            self.sessions[s_id] = ChatSession(s_id)
            return self.sessions[s_id]
        return self.sessions[session_id]

    def process_message(self, session_id: str, user_input: str) -> Dict[str, Any]:
        """
        Processes incoming user message or option selection and returns
        the assistant's response with prompt options and metadata.
        """
        session = self.get_or_create_session(session_id)
        text = user_input.strip()

        # Log user message
        if text:
            session.history.append({"sender": "user", "text": text, "time": datetime.now().strftime("%H:%M")})

        # Global commands
        lower = text.lower()
        if lower in ["reset", "restart", "start over", "clear", "hello", "hi", "menu"]:
            session.reset()
            return self._stage1_welcome(session)

        # Check if user pasted a URL at ANY stage
        extracted = extract_urls(text)
        if extracted and session.state not in [
            STATE_INCIDENT_CLICKED, STATE_INCIDENT_PASSWORD, STATE_INCIDENT_BANKING,
            STATE_INCIDENT_OTP, STATE_INCIDENT_DOWNLOAD, STATE_INCIDENT_INSTALLED
        ]:
            session.current_url = extracted[0]
            session.state = STATE_AWAITING_CHANNEL
            return self._ask_channel(session, url=session.current_url)

        # Dispatch based on current state
        if session.state == STATE_WELCOME:
            return self._handle_welcome_choice(session, text)

        elif session.state == STATE_AWAITING_URL:
            if extracted:
                session.current_url = extracted[0]
                session.state = STATE_AWAITING_CHANNEL
                return self._ask_channel(session, url=session.current_url)
            elif "." in text and " " not in text:
                session.current_url = text
                session.state = STATE_AWAITING_CHANNEL
                return self._ask_channel(session, url=session.current_url)
            else:
                resp = {
                    "text": "I didn't detect a valid link in that message. Please paste the full website address or URL (e.g., https://example.com or paypa1-login.xyz).",
                    "options": ["Cancel / Back to Menu"],
                    "state": session.state
                }
                session.history.append({"sender": "bot", "text": resp["text"], "time": datetime.now().strftime("%H:%M")})
                return resp

        elif session.state == STATE_AWAITING_CHANNEL:
            session.source_channel = text
            session.state = STATE_AWAITING_CLAIM
            return self._ask_claim(session)

        elif session.state == STATE_AWAITING_CLAIM:
            session.claim_type = text
            session.state = STATE_SHOW_RESULT
            return self._run_analysis_and_report(session)

        elif session.state in [STATE_SHOW_RESULT, STATE_FOLLOW_UP]:
            return self._handle_follow_up(session, text)

        # Incident Response Triage States
        elif session.state == STATE_INCIDENT_CLICKED:
            session.incident_answers["clicked"] = "yes" in lower or "clicked" in lower
            session.state = STATE_INCIDENT_PASSWORD
            return self._incident_ask_password(session)

        elif session.state == STATE_INCIDENT_PASSWORD:
            session.incident_answers["entered_password"] = "yes" in lower or "entered" in lower
            session.state = STATE_INCIDENT_BANKING
            return self._incident_ask_banking(session)

        elif session.state == STATE_INCIDENT_BANKING:
            session.incident_answers["entered_banking"] = "yes" in lower or "entered" in lower or "card" in lower
            session.state = STATE_INCIDENT_OTP
            return self._incident_ask_otp(session)

        elif session.state == STATE_INCIDENT_OTP:
            session.incident_answers["shared_otp"] = "yes" in lower or "shared" in lower
            session.state = STATE_INCIDENT_DOWNLOAD
            return self._incident_ask_download(session)

        elif session.state == STATE_INCIDENT_DOWNLOAD:
            session.incident_answers["downloaded_file"] = "yes" in lower or "downloaded" in lower
            session.state = STATE_INCIDENT_INSTALLED
            return self._incident_ask_installed(session)

        elif session.state == STATE_INCIDENT_INSTALLED:
            session.incident_answers["installed_app"] = "yes" in lower or "installed" in lower or "ran" in lower
            session.state = STATE_INCIDENT_SUMMARY
            return self._incident_provide_containment_plan(session)

        elif session.state == STATE_INCIDENT_SUMMARY:
            if "check" in lower or "url" in lower:
                session.reset()
                session.state = STATE_AWAITING_URL
                return self._ask_url_direct(session)
            elif "learn" in lower:
                return self._show_learn_menu(session)
            else:
                session.reset()
                return self._stage1_welcome(session)

        elif session.state == STATE_LEARN_MENU:
            return self._handle_learn_choice(session, text)

        # Fallback
        session.reset()
        return self._stage1_welcome(session)

    # -------------------------------------------------------------------------
    # STAGE 1: WELCOME & INTENTION
    # -------------------------------------------------------------------------
    def _stage1_welcome(self, session: ChatSession) -> Dict[str, Any]:
        session.state = STATE_WELCOME
        text = (
            "Hello! 👋 Welcome to **PhishGuard AI** – Your Cybersecurity Assistant.\n\n"
            "I can help you identify phishing websites, analyze suspicious links, and guide you if you've encountered an online scam.\n\n"
            "What would you like to do today?"
        )
        options = [
            "1. 🔍 Check a suspicious URL",
            "2. 🌐 Check whether a website is safe",
            "3. 🚨 I clicked a suspicious link!",
            "4. 📚 Learn about phishing attacks"
        ]
        resp = {"text": text, "options": options, "state": session.state}
        session.history.append({"sender": "bot", "text": text, "options": options, "time": datetime.now().strftime("%H:%M")})
        return resp

    def _handle_welcome_choice(self, session: ChatSession, text: str) -> Dict[str, Any]:
        lower = text.lower()
        if "1" in text or "suspicious" in lower or "check a" in lower:
            session.state = STATE_AWAITING_URL
            return self._ask_url_direct(session)

        elif "2" in text or "website is safe" in lower or "safe" in lower:
            session.state = STATE_AWAITING_URL
            return self._ask_url_direct(session, is_safety_check=True)

        elif "3" in text or "clicked" in lower or "emergency" in lower or "scam" in lower:
            session.state = STATE_INCIDENT_CLICKED
            return self._start_incident_response(session)

        elif "4" in text or "learn" in lower or "guide" in lower:
            session.state = STATE_LEARN_MENU
            return self._show_learn_menu(session)

        else:
            return self._stage1_welcome(session)

    # -------------------------------------------------------------------------
    # STAGE 2: COLLECT URL & CONTEXT QUESTIONS
    # -------------------------------------------------------------------------
    def _ask_url_direct(self, session: ChatSession, is_safety_check: bool = False) -> Dict[str, Any]:
        if is_safety_check:
            msg = "Please paste the website address or URL you'd like to verify for safety (e.g. `https://mybank.com`):"
        else:
            msg = "Please paste the suspicious URL you want me to analyze (e.g. from an email, SMS, or chat message):"

        resp = {
            "text": msg,
            "options": ["Paste from Clipboard", "Back to Menu"],
            "state": session.state
        }
        session.history.append({"sender": "bot", "text": msg, "time": datetime.now().strftime("%H:%M")})
        return resp

    def _ask_channel(self, session: ChatSession, url: str) -> Dict[str, Any]:
        msg = (
            f"Got it! Target URL to inspect: `{url}`\n\n"
            "To help me assess the context, **where did you receive this link?**"
        )
        options = [
            "📱 SMS / Text Message",
            "📧 Email",
            "💬 WhatsApp / Telegram",
            "📸 Instagram / Facebook",
            "🌐 Web Search / Other Site",
            "⏩ Skip this question"
        ]
        resp = {"text": msg, "options": options, "state": session.state}
        session.history.append({"sender": "bot", "text": msg, "options": options, "time": datetime.now().strftime("%H:%M")})
        return resp

    def _ask_claim(self, session: ChatSession) -> Dict[str, Any]:
        msg = (
            f"Noted: Received via **{session.source_channel}**.\n\n"
            "**What does the message associated with this link claim?**"
        )
        options = [
            "🏦 Bank / KYC verification alert",
            "🎁 Prize, lottery, or gift claim",
            "💼 Job or investment opportunity",
            "⚠️ Account suspension / urgent action",
            "💳 Payment or billing request",
            "📦 Package delivery fee / update",
            "⏩ Skip / Just plain link"
        ]
        resp = {"text": msg, "options": options, "state": session.state}
        session.history.append({"sender": "bot", "text": msg, "options": options, "time": datetime.now().strftime("%H:%M")})
        return resp

    # -------------------------------------------------------------------------
    # STAGE 3 & 4: TECHNICAL ENGINE ANALYSIS & PRESENTATION
    # -------------------------------------------------------------------------
    def _run_analysis_and_report(self, session: ChatSession) -> Dict[str, Any]:
        target_url = session.current_url or ""
        # Run detection engine
        analysis = self.detector.analyze(target_url, resolve_shortener=True)
        session.last_analysis = analysis

        score = analysis.get("score", 0)
        verdict = analysis.get("verdict", "UNKNOWN")
        threat_level = analysis.get("threat_level", "SAFE")
        badge_color = analysis.get("badge_color", "#10B981")
        reasons = analysis.get("reasons", [])
        tags = analysis.get("threat_tags", [])
        details = analysis.get("details", {})

        # Context-based risk amplification
        context_warnings = []
        claim_lower = (session.claim_type or "").lower()
        channel_lower = (session.source_channel or "").lower()

        if any(w in claim_lower for w in ["bank", "kyc", "suspension", "urgent", "payment"]) and score >= 20:
            context_warnings.append("🚨 High-urgency message claim (Banking/KYC/Suspension) paired with an unverified external domain is a textbook phishing indicator.")
            score = min(100, score + 10)
        if "sms" in channel_lower and any(w in claim_lower for w in ["package", "delivery", "kyc"]):
            context_warnings.append("📱 SMS Delivery/KYC lure: One of the most prevalent Smishing techniques.")

        # Determine user advice based on score
        if score >= 65:
            risk_label = "HIGH RISK — PHISHING / FAKE URL"
            risk_badge = "🔴 High Risk"
            recommendation = (
                "⛔ **DO NOT CLICK OR INTERACT WITH THIS LINK!**\n"
                "• Do **NOT** enter your username, password, banking details, or OTP.\n"
                "• Delete the message immediately and block the sender."
            )
        elif score >= 25:
            risk_label = "MODERATE RISK — SUSPICIOUS"
            risk_badge = "🟡 Suspicious"
            recommendation = (
                "⚠️ **PROCEED WITH EXTREME CAUTION**\n"
                "• Do not enter sensitive credentials unless you have verified the domain independently.\n"
                "• Always navigate to the official app or website directly instead of clicking."
            )
        else:
            risk_label = "LOW RISK — LIKELY SAFE"
            risk_badge = "🟢 Likely Safe"
            recommendation = (
                "✅ **VERIFIED DOMAIN STRUCTURE**\n"
                "• This link matches legitimate website structure and reputation standards.\n"
                "• Keep your browser updated and ensure the padlock (HTTPS) is visible."
            )

        # Build clean formatted report card
        report_lines = [
            f"### 🛡️ PhishGuard AI – Scan Report",
            f"**Verdict**: {risk_badge} ({risk_label})",
            f"**Risk Score**: `{score}/100`",
            "",
            f"**Submitted URL**: `{target_url}`",
            f"**Registered Domain**: `{details.get('registered_domain', 'N/A')}`",
            f"**Protocol**: `{details.get('scheme', 'N/A').upper()}` | **Resolved IP**: `{details.get('resolved_ip', 'N/A')}`",
            "",
            "**🔍 Potential Warning Signs & Findings:**"
        ]

        all_findings = reasons + context_warnings
        for r in all_findings[:5]:
            report_lines.append(f"• {r}")

        report_lines.extend([
            "",
            "**🛡️ Security Recommendation:**",
            recommendation
        ])

        report_text = "\n".join(report_lines)

        follow_up_options = [
            "❓ Why is this URL suspicious?",
            "🚨 I already clicked this link!",
            "🛡️ How do I report this scam?",
            "🔄 Check another URL"
        ]

        resp = {
            "text": report_text,
            "options": follow_up_options,
            "state": STATE_SHOW_RESULT,
            "report_data": {
                "url": target_url,
                "score": score,
                "verdict": verdict,
                "badge_color": badge_color,
                "threat_tags": tags,
                "reasons": all_findings,
                "details": details
            }
        }

        session.history.append({"sender": "bot", "text": report_text, "options": follow_up_options, "time": datetime.now().strftime("%H:%M")})
        return resp

    # -------------------------------------------------------------------------
    # STAGE 5: FOLLOW-UP QUESTIONS & EXPLANATIONS
    # -------------------------------------------------------------------------
    def _handle_follow_up(self, session: ChatSession, text: str) -> Dict[str, Any]:
        lower = text.lower()
        analysis = session.last_analysis or {}

        if "why" in lower or "explain" in lower:
            reasons = analysis.get("reasons", [])
            details = analysis.get("details", {})
            explanation = (
                "### 🔍 Detailed Forensic Breakdown:\n\n"
                f"1. **Domain Ownership**: The link points to `{details.get('registered_domain', 'N/A')}`, NOT the legitimate official brand.\n"
                f"2. **Subdomain Hierarchy**: Subdomain was `{details.get('subdomain', '(none)')}`. Phishers use legitimate brand names in subdomains to trick you.\n"
                f"3. **Top-Level Domain (TLD)**: The domain ends in `.{details.get('tld', '')}`.\n"
                f"4. **Security Finding**: {reasons[0] if reasons else 'Domain lacks verified history.'}\n\n"
                "**Crucial Rule**: Phishing attackers register cheap or lookalike domains and design fake login pages that steal what you type in real time."
            )
            options = ["🚨 I already clicked this link!", "🔄 Check another URL", "Back to Menu"]
            resp = {"text": explanation, "options": options, "state": session.state}
            session.history.append({"sender": "bot", "text": explanation, "options": options, "time": datetime.now().strftime("%H:%M")})
            return resp

        elif "clicked" in lower or "already clicked" in lower:
            session.state = STATE_INCIDENT_CLICKED
            return self._start_incident_response(session)

        elif "report" in lower:
            report_info = (
                "### 📢 How to Report Phishing Scams:\n\n"
                "• **SMS Phishing (Smishing)**: Forward the message to your mobile carrier spam number (in many regions: **7726** / SPAM).\n"
                "• **Email Phishing**: In Gmail or Outlook, click the three dots `⋮` and select **'Report Phishing'**.\n"
                "• **Official Brand**: If spoofing a bank or company (e.g. PayPal, Apple, Amazon), forward the link to their official abuse address (e.g., `phishing@paypal.com` or `reportphishing@apple.com`).\n"
                "• **National Cybercrime Reporting**: Report online scam attempts to your local government cybersecurity portal (e.g., `cybercrime.gov.in`, `ic3.gov`, or `ncsc.gov.uk`)."
            )
            options = ["🚨 What if I entered my password?", "🔄 Check another URL", "Back to Menu"]
            resp = {"text": report_info, "options": options, "state": session.state}
            session.history.append({"sender": "bot", "text": report_info, "options": options, "time": datetime.now().strftime("%H:%M")})
            return resp

        elif "check another" in lower or "another url" in lower:
            session.reset()
            session.state = STATE_AWAITING_URL
            return self._ask_url_direct(session)

        else:
            session.reset()
            return self._stage1_welcome(session)

    # -------------------------------------------------------------------------
    # INCIDENT RESPONSE MODE (Emergency Triage)
    # -------------------------------------------------------------------------
    def _start_incident_response(self, session: ChatSession) -> Dict[str, Any]:
        session.state = STATE_INCIDENT_CLICKED
        msg = (
            "🚨 **INCIDENT RESPONSE PROTOCOL ACTIVATED** 🚨\n\n"
            "Don't panic! I am here to help you secure your accounts and contain the risk.\n\n"
            "I will ask you 6 quick questions to assess your exact exposure level.\n\n"
            "**Question 1 of 6:**\n"
            "**Did you click or tap on the suspicious link?**"
        )
        options = ["Yes, I clicked it", "No, I haven't clicked it"]
        resp = {"text": msg, "options": options, "state": session.state}
        session.history.append({"sender": "bot", "text": msg, "options": options, "time": datetime.now().strftime("%H:%M")})
        return resp

    def _incident_ask_password(self, session: ChatSession) -> Dict[str, Any]:
        msg = (
            "**Question 2 of 6:**\n"
            "**Did you enter your username, password, or login credentials on the website?**\n"
            "*(Reminder: Never type your real passwords into this chat)*"
        )
        options = ["Yes, I entered my password", "No credentials entered"]
        resp = {"text": msg, "options": options, "state": session.state}
        session.history.append({"sender": "bot", "text": msg, "options": options, "time": datetime.now().strftime("%H:%M")})
        return resp

    def _incident_ask_banking(self, session: ChatSession) -> Dict[str, Any]:
        msg = (
            "**Question 3 of 6:**\n"
            "**Did you enter any banking or payment information?**\n"
            "(e.g., Credit/Debit card number, CVV, expiry date, bank account number, or UPI ID)"
        )
        options = ["Yes, I entered banking details", "No financial details shared"]
        resp = {"text": msg, "options": options, "state": session.state}
        session.history.append({"sender": "bot", "text": msg, "options": options, "time": datetime.now().strftime("%H:%M")})
        return resp

    def _incident_ask_otp(self, session: ChatSession) -> Dict[str, Any]:
        msg = (
            "**Question 4 of 6:**\n"
            "**Did you share or enter an OTP (One-Time Password) or 2FA verification code?**\n"
            "*(Attackers use OTPs for immediate account takeovers or unauthorized transactions)*"
        )
        options = ["Yes, I submitted an OTP", "No OTP was shared"]
        resp = {"text": msg, "options": options, "state": session.state}
        session.history.append({"sender": "bot", "text": msg, "options": options, "time": datetime.now().strftime("%H:%M")})
        return resp

    def _incident_ask_download(self, session: ChatSession) -> Dict[str, Any]:
        msg = (
            "**Question 5 of 6:**\n"
            "**Did the website download any file to your device?**\n"
            "(e.g., `.apk`, `.exe`, `.zip`, `.scr`, or an unexpected document)"
        )
        options = ["Yes, a file was downloaded", "No file downloaded"]
        resp = {"text": msg, "options": options, "state": session.state}
        session.history.append({"sender": "bot", "text": msg, "options": options, "time": datetime.now().strftime("%H:%M")})
        return resp

    def _incident_ask_installed(self, session: ChatSession) -> Dict[str, Any]:
        msg = (
            "**Question 6 of 6:**\n"
            "**Did you install any application or run the downloaded file?**"
        )
        options = ["Yes, I installed/ran it", "No, I did not run it"]
        resp = {"text": msg, "options": options, "state": session.state}
        session.history.append({"sender": "bot", "text": msg, "options": options, "time": datetime.now().strftime("%H:%M")})
        return resp

    def _incident_provide_containment_plan(self, session: ChatSession) -> Dict[str, Any]:
        answers = session.incident_answers
        plan_items = []
        urgency = "LOW"

        # Triage answers
        pwd_compromised = answers.get("entered_password")
        bank_compromised = answers.get("entered_banking")
        otp_compromised = answers.get("shared_otp")
        file_downloaded = answers.get("downloaded_file")
        app_installed = answers.get("installed_app")

        if bank_compromised or otp_compromised:
            urgency = "CRITICAL EMERGENCY"
            plan_items.append(
                "🚨 **1. IMMEDIATE FINANCIAL FREEZE (CRITICAL)**:\n"
                "• Call your bank's 24/7 fraud emergency helpline **right now**.\n"
                "• Request an immediate freeze / block on your credit/debit card and net banking.\n"
                "• Report unauthorized transactions immediately — fast reporting is essential to recover funds under zero-liability fraud rules."
            )

        if pwd_compromised:
            if urgency != "CRITICAL EMERGENCY":
                urgency = "HIGH RISK"
            plan_items.append(
                "🔑 **2. CREDENTIAL CONTAINMENT**:\n"
                "• **Change your password immediately** by navigating directly to the official website or official app (do NOT use links from your history).\n"
                "• If you reuse this password on any other account (e.g. Gmail, banking, social media), **change those passwords immediately as well**.\n"
                "• Enable **Multi-Factor Authentication (MFA / 2FA)** using an authenticator app (e.g. Google Authenticator) rather than SMS where possible.\n"
                "• Select **'Log out of all other active sessions'** in your account security settings."
            )

        if app_installed or file_downloaded:
            if urgency == "LOW":
                urgency = "MODERATE RISK"
            plan_items.append(
                "💻 **3. MALWARE & DEVICE DISINFECTION**:\n"
                + ("• **Disconnect your device from Wi-Fi and mobile data immediately** to prevent data exfiltration.\n" if app_installed else "")
                + "• Do **NOT** open the downloaded file. Delete it from your Downloads folder and empty your Recycle Bin/Trash.\n"
                + "• Run a full deep scan using **Windows Defender** or a trusted antivirus.\n"
                + ("• Check Settings > Apps > Installed apps for unfamiliar software installed today and uninstall it immediately." if app_installed else "")
            )

        if not pwd_compromised and not bank_compromised and not otp_compromised and not app_installed:
            plan_items.append(
                "🛡️ **SAFE CONTAINMENT**: Since you didn't share passwords, banking info, OTPs, or install files, your accounts remain secure.\n"
                "• Clear your browser cookies and cache for the last 24 hours.\n"
                "• Block the sender's phone number or email address."
            )

        plan_items.append(
            "🔒 **GENERAL SAFETY REMINDER**:\n"
            "PhishGuard AI and legitimate institutions will **never** ask for your actual passwords, PINs, or OTPs."
        )

        plan_text = (
            f"### 🛡️ Incident Response Action Plan — [{urgency}]\n\n"
            + "\n\n".join(plan_items)
        )

        options = ["🔍 Check another URL", "📚 Learn how to spot scams", "Back to Main Menu"]
        resp = {"text": plan_text, "options": options, "state": STATE_INCIDENT_SUMMARY}
        session.history.append({"sender": "bot", "text": plan_text, "options": options, "time": datetime.now().strftime("%H:%M")})
        return resp

    # -------------------------------------------------------------------------
    # EDUCATION & KNOWLEDGE BASE
    # -------------------------------------------------------------------------
    def _show_learn_menu(self, session: ChatSession) -> Dict[str, Any]:
        session.state = STATE_LEARN_MENU
        text = (
            "### 📚 PhishGuard Cybersecurity Knowledge Hub\n\n"
            "Select a topic below to learn how modern cybercriminals operate and how to protect yourself:"
        )
        options = [
            "1. 📱 SMS Phishing (Smishing) tactics",
            "2. 🔍 Homoglyphs & Lookalike domains",
            "3. 🎭 Subdomain Impersonation tricks",
            "4. 🚨 Top Red Flags in any message",
            "Back to Main Menu"
        ]
        resp = {"text": text, "options": options, "state": session.state}
        session.history.append({"sender": "bot", "text": text, "options": options, "time": datetime.now().strftime("%H:%M")})
        return resp

    def _handle_learn_choice(self, session: ChatSession, text: str) -> Dict[str, Any]:
        lower = text.lower()
        if "1" in text or "sms" in lower or "smishing" in lower:
            info = (
                "### 📱 SMS Phishing (Smishing):\n\n"
                "• **How it works**: Attackers send SMS messages claiming an urgent package delivery fee (DHL/USPS), electric bill cutoff, or bank KYC expiry.\n"
                "• **The trick**: They include a shortened link (`bit.ly`, `tinyurl`) or a disposable domain (`.xyz`, `.top`).\n"
                "• **Defense**: Legitimate banks and delivery companies NEVER demand urgent credential verification via SMS links."
            )
        elif "2" in text or "homoglyph" in lower or "lookalike" in lower:
            info = (
                "### 🔍 Homoglyphs & Typosquatting:\n\n"
                "• **Character Swap**: Replacing `o` with `0` (`g00gle.com`), `l` with `1` (`paypa1.com`), or `m` with `rn` (`arnazon.com`).\n"
                "• **Unicode Spoofing**: Cyrillic letters that look identical to Latin letters (`xn--...`).\n"
                "• **Defense**: PhishGuard AI automatically detects homoglyphs and alerts you immediately."
            )
        elif "3" in text or "subdomain" in lower:
            info = (
                "### 🎭 Subdomain Impersonation:\n\n"
                "• **How it works**: Attackers register `evil-domain.com` and create subdomains like `paypal.com.account-verify.evil-domain.com`.\n"
                "• **The trick**: Victims glance at the first word ('paypal.com') and think it's authentic.\n"
                "• **Defense**: Always check the **registered domain** (the last two parts before the first `/`). In the above, the real site is `evil-domain.com`!"
            )
        else:
            info = (
                "### 🚨 Top 4 Red Flags in Any Message:\n\n"
                "1. **Artificial Urgency**: 'Account suspended in 2 hours!', 'Action required now!'.\n"
                "2. **Suspicious Senders**: Unofficial numbers, Gmail/Yahoo addresses claiming to represent corporations.\n"
                "3. **Generic Greetings**: 'Dear Customer', 'Attention user' instead of your name.\n"
                "4. **Mismatched Links**: The link text says one thing, but points to a completely different domain."
            )

        options = ["📚 More Topics", "🔍 Check a URL", "Back to Main Menu"]
        resp = {"text": info, "options": options, "state": STATE_LEARN_MENU}
        session.history.append({"sender": "bot", "text": info, "options": options, "time": datetime.now().strftime("%H:%M")})
        return resp
