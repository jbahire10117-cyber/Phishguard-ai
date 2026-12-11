"""
Modern Desktop GUI for PhishGuard AI using CustomTkinter.
Supports live scanning, background guard toggling, history review, and whitelist/blacklist rules.
"""

import sys
import os
import time
import webbrowser
import threading
from datetime import datetime
import tkinter as tk
from tkinter import messagebox
import customtkinter as ctk
import pyperclip

from config import (
    load_settings, save_settings,
    load_history, save_history,
    DEFAULT_WHITELIST, DEFAULT_BLACKLIST
)
from detector import URLDetector, extract_urls
from cursor_popup import CursorPopupHUD
from background_guard import BackgroundGuard
from tray_manager import TrayManager
from chatbot_engine import ChatbotEngine


class PhishGuardGUI:
    def __init__(self, root: ctk.CTk):
        self.root = root
        self.root.title("PhishGuard AI — Advanced Phishing & Fake URL Detector")
        self.root.geometry("1060x760")
        self.root.minsize(920, 680)

        # Set Dark Mode theme
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        # Load persisted settings and history
        self.settings = load_settings()
        self.history = load_history()

        # Initialize detector
        self.detector = URLDetector(
            custom_whitelist=self.settings.get("custom_whitelist", []),
            custom_blacklist=self.settings.get("custom_blacklist", [])
        )

        # Initialize Cursor Popup HUD
        self.cursor_hud = CursorPopupHUD(self.root, on_open_report=self.open_full_report_from_hud)

        # Initialize Background Guard
        self.background_guard = BackgroundGuard(
            self.detector,
            on_threat_detected=self.on_background_threat_detected,
            on_cursor_moved_away=self.on_cursor_moved_away
        )
        self.background_guard.update_settings(self.settings)

        # Initialize System Tray
        self.tray = TrayManager(
            on_show_window=self.restore_window_from_tray,
            on_toggle_guard=self.toggle_guard_from_tray,
            on_scan_clipboard=self.scan_clipboard_action,
            on_exit=self.quit_application
        )

        # Track currently analyzed result
        self.current_result = None

        # Initialize Cybersecurity Assistant Chatbot Engine
        self.chatbot_engine = ChatbotEngine(self.detector)
        self.chat_session_id = "desktop_session"
        self._web_server_started = False

        # Build UI
        self._build_header()
        self._build_tabs()

        # Intercept window close button for background minimization
        self.root.protocol("WM_DELETE_WINDOW", self.on_window_close_clicked)

        # Start background guard if enabled in settings
        if self.settings.get("background_guard_enabled", True):
            self.background_guard.start()

        # Start tray
        self.tray.start()

    def _build_header(self):
        """Top navigation banner."""
        header = ctk.CTkFrame(self.root, height=72, fg_color="#0F172A", corner_radius=0)
        header.pack(fill="x", side="top")
        header.pack_propagate(False)

        # Logo & App Title
        title_box = ctk.CTkFrame(header, fg_color="transparent")
        title_box.pack(side="left", padx=20, pady=12)

        icon_lbl = ctk.CTkLabel(
            title_box,
            text="🛡️",
            font=ctk.CTkFont(size=26)
        )
        icon_lbl.pack(side="left", padx=(0, 10))

        text_box = ctk.CTkFrame(title_box, fg_color="transparent")
        text_box.pack(side="left")

        title_lbl = ctk.CTkLabel(
            text_box,
            text="PhishGuard AI",
            font=ctk.CTkFont(family="Segoe UI", size=20, weight="bold"),
            text_color="#F8FAFC"
        )
        title_lbl.pack(anchor="w")

        subtitle_lbl = ctk.CTkLabel(
            text_box,
            text="Live Anti-Phishing & Fake URL Sentinel",
            font=ctk.CTkFont(family="Segoe UI", size=11),
            text_color="#94A3B8"
        )
        subtitle_lbl.pack(anchor="w")

        # Live Guard Status Pill & Switch on the right
        right_controls = ctk.CTkFrame(header, fg_color="transparent")
        right_controls.pack(side="right", padx=20, pady=12)

        self.guard_status_label = ctk.CTkLabel(
            right_controls,
            text="● Live Guard: ACTIVE",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            text_color="#10B981"
        )
        self.guard_status_label.pack(side="left", padx=(0, 15))

        self.guard_switch = ctk.CTkSwitch(
            right_controls,
            text="Background Guard",
            font=ctk.CTkFont(family="Segoe UI", size=12),
            command=self._on_guard_switch_toggled,
            onvalue=True,
            offvalue=False
        )
        if self.settings.get("background_guard_enabled", True):
            self.guard_switch.select()
        else:
            self.guard_switch.deselect()
            self.guard_status_label.configure(text="○ Live Guard: OFF", text_color="#94A3B8")
        self.guard_switch.pack(side="left")

    def _build_tabs(self):
        """Construct the tab view."""
        self.tabview = ctk.CTkTabview(self.root, fg_color="#1E293B", corner_radius=10)
        self.tabview.pack(fill="both", expand=True, padx=16, pady=14)

        self.tab_chat = self.tabview.add("🤖 AI Cyber Assistant")
        self.tab_scanner = self.tabview.add("🛡️ URL Scanner")
        self.tab_guard = self.tabview.add("⚡ Live Guard & Background")
        self.tab_history = self.tabview.add("📜 Scan History")
        self.tab_rules = self.tabview.add("⚙️ Custom Rules")
        self.tab_guide = self.tabview.add("💡 Threat Guide")

        self._setup_chat_tab()
        self._setup_scanner_tab()
        self._setup_guard_tab()
        self._setup_history_tab()
        self._setup_rules_tab()
        self._setup_guide_tab()

    # =========================================================================
    # TAB 0: CYBERSECURITY ASSISTANT CHATBOT
    # =========================================================================
    def _setup_chat_tab(self):
        """Build the conversational Cybersecurity Assistant Chatbot interface."""
        parent = self.tab_chat

        # 1. Header Bar with Status and Quick Actions
        hdr = ctk.CTkFrame(parent, fg_color="#0F172A", corner_radius=8, height=44)
        hdr.pack(fill="x", padx=10, pady=(6, 4))
        hdr.pack_propagate(False)

        left_hdr = ctk.CTkFrame(hdr, fg_color="transparent")
        left_hdr.pack(side="left", padx=10)

        ctk.CTkLabel(
            left_hdr,
            text="🛡️ PhishGuard AI – Your Cybersecurity Assistant",
            font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
            text_color="#F8FAFC"
        ).pack(side="left")

        ctk.CTkLabel(
            left_hdr,
            text="  ● Online",
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            text_color="#10B981"
        ).pack(side="left")

        right_hdr = ctk.CTkFrame(hdr, fg_color="transparent")
        right_hdr.pack(side="right", padx=10)

        btn_emergency = ctk.CTkButton(
            right_hdr,
            text="🚨 I Clicked a Link!",
            font=ctk.CTkFont(size=11, weight="bold"),
            fg_color="#EF4444",
            hover_color="#DC2626",
            height=28,
            command=lambda: self._send_chat_message("3. 🚨 I clicked a suspicious link!")
        )
        btn_emergency.pack(side="left", padx=4)

        btn_restart = ctk.CTkButton(
            right_hdr,
            text="🔄 Restart",
            font=ctk.CTkFont(size=11),
            fg_color="#334155",
            hover_color="#475569",
            height=28,
            width=70,
            command=self._restart_chat
        )
        btn_restart.pack(side="left", padx=4)

        btn_web = ctk.CTkButton(
            right_hdr,
            text="🌐 Open Web Chat",
            font=ctk.CTkFont(size=11),
            fg_color="#0284C7",
            hover_color="#0369A1",
            height=28,
            command=self._open_web_chat
        )
        btn_web.pack(side="left", padx=4)

        # 2. Main Chat Message Stream
        self.chat_scroll = ctk.CTkScrollableFrame(parent, fg_color="transparent")
        self.chat_scroll.pack(fill="both", expand=True, padx=6, pady=4)

        # 3. Interactive Quick-Reply Options Bar
        self.chat_options_container = ctk.CTkFrame(parent, fg_color="#0F172A", corner_radius=8)
        self.chat_options_container.pack(fill="x", padx=10, pady=(0, 4))

        # 4. Input Row
        input_bar = ctk.CTkFrame(parent, fg_color="#0F172A", corner_radius=8, height=48)
        input_bar.pack(fill="x", padx=10, pady=(0, 8))
        input_bar.pack_propagate(False)

        btn_paste = ctk.CTkButton(
            input_bar,
            text="📋 Paste",
            width=70,
            height=34,
            fg_color="#334155",
            hover_color="#475569",
            command=self._paste_into_chat
        )
        btn_paste.pack(side="left", padx=(8, 6), pady=6)

        self.chat_entry = ctk.CTkEntry(
            input_bar,
            placeholder_text="Type your response, answer questions, or paste any suspicious URL...",
            font=ctk.CTkFont(family="Segoe UI", size=12),
            height=34,
            fg_color="#1E293B",
            border_color="#334155"
        )
        self.chat_entry.pack(side="left", fill="x", expand=True, padx=(0, 8), pady=6)
        self.chat_entry.bind("<Return>", lambda event: self._on_chat_submit())

        btn_send = ctk.CTkButton(
            input_bar,
            text="Send ➔",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            width=80,
            height=34,
            fg_color="#2563EB",
            hover_color="#1D4ED8",
            command=self._on_chat_submit
        )
        btn_send.pack(side="left", padx=(0, 8), pady=6)

        # Launch initial welcome message
        self._send_chat_message("hello", is_initial=True)

    def _paste_into_chat(self):
        try:
            txt = pyperclip.paste()
            if txt:
                self.chat_entry.delete(0, tk.END)
                self.chat_entry.insert(0, txt.strip())
                self.chat_entry.focus()
        except Exception:
            pass

    def _restart_chat(self):
        for child in self.chat_scroll.winfo_children():
            child.destroy()
        session = self.chatbot_engine.get_or_create_session(self.chat_session_id)
        session.reset()
        self._send_chat_message("hello", is_initial=True)

    def _on_chat_submit(self):
        msg = self.chat_entry.get().strip()
        if msg:
            self.chat_entry.delete(0, tk.END)
            self._send_chat_message(msg)

    def _send_chat_message(self, text: str, is_initial: bool = False):
        if not is_initial:
            self._render_user_bubble(text)

        # Process message with chatbot engine
        response_data = self.chatbot_engine.process_message(self.chat_session_id, text)
        self._render_bot_bubble(response_data)
        self._render_chat_options(response_data.get("options", []))

        # Auto-scroll to bottom
        self.root.after(50, self._scroll_chat_to_bottom)

    def _scroll_chat_to_bottom(self):
        try:
            self.chat_scroll._parent_canvas.yview_moveto(1.0)
        except Exception:
            pass

    def _render_user_bubble(self, text: str):
        row = ctk.CTkFrame(self.chat_scroll, fg_color="transparent")
        row.pack(fill="x", pady=4, padx=6)

        bubble = ctk.CTkFrame(row, fg_color="#2563EB", corner_radius=12)
        bubble.pack(side="right", padx=(80, 4))

        lbl = ctk.CTkLabel(
            bubble,
            text=text,
            font=ctk.CTkFont(family="Segoe UI", size=12),
            text_color="#FFFFFF",
            justify="left",
            wraplength=600
        )
        lbl.pack(padx=12, pady=8)

    def _render_bot_bubble(self, data: dict):
        text = data.get("text", "")
        report_data = data.get("report_data")

        row = ctk.CTkFrame(self.chat_scroll, fg_color="transparent")
        row.pack(fill="x", pady=6, padx=6)

        avatar = ctk.CTkLabel(
            row,
            text="🛡️",
            font=ctk.CTkFont(size=20),
            width=32,
            height=32
        )
        avatar.pack(side="left", anchor="n", padx=(0, 6))

        bubble = ctk.CTkFrame(
            row,
            fg_color="#0F172A",
            corner_radius=12,
            border_width=1,
            border_color="#334155"
        )
        bubble.pack(side="left", fill="x", expand=True, padx=(0, 60))

        # Main message text
        lbl = ctk.CTkLabel(
            bubble,
            text=text,
            font=ctk.CTkFont(family="Segoe UI", size=12),
            text_color="#F8FAFC",
            justify="left",
            anchor="w",
            wraplength=720
        )
        lbl.pack(fill="x", padx=14, pady=10)

        # If a structured scan report was generated, embed report visual card
        if report_data:
            score = report_data.get("score", 0)
            badge_color = report_data.get("badge_color", "#10B981")
            card_frame = ctk.CTkFrame(bubble, fg_color="#1E293B", corner_radius=8, border_width=2, border_color=badge_color)
            card_frame.pack(fill="x", padx=12, pady=(0, 10))

            card_top = ctk.CTkFrame(card_frame, fg_color="transparent")
            card_top.pack(fill="x", padx=12, pady=8)

            badge = ctk.CTkLabel(
                card_top,
                text=f"  {report_data.get('verdict', 'VERIFIED')}  ",
                font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
                fg_color=badge_color,
                text_color="#FFFFFF",
                corner_radius=4,
                height=24
            )
            badge.pack(side="left")

            score_lbl = ctk.CTkLabel(
                card_top,
                text=f"Threat Score: {score}/100",
                font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
                text_color="#E2E8F0"
            )
            score_lbl.pack(side="right")

            bar = ctk.CTkProgressBar(card_frame, height=8, corner_radius=4, progress_color=badge_color, fg_color="#334155")
            bar.set(score / 100.0)
            bar.pack(fill="x", padx=12, pady=(0, 8))

    def _render_chat_options(self, options: list):
        for child in self.chat_options_container.winfo_children():
            child.destroy()

        if not options:
            return

        opt_scroll = ctk.CTkScrollableFrame(self.chat_options_container, fg_color="transparent", height=42, orientation="horizontal")
        opt_scroll.pack(fill="x", padx=6, pady=4)

        for opt in options:
            is_emergency = "🚨" in opt or "Clicked" in opt or "Emergency" in opt
            btn = ctk.CTkButton(
                opt_scroll,
                text=opt,
                font=ctk.CTkFont(size=11),
                height=28,
                fg_color="#EF4444" if is_emergency else "#1E293B",
                hover_color="#DC2626" if is_emergency else "#2563EB",
                text_color="#FFFFFF" if is_emergency else "#38BDF8",
                border_width=1,
                border_color="#F87171" if is_emergency else "#334155",
                command=lambda o=opt: self._handle_option_clicked(o)
            )
            btn.pack(side="left", padx=4)

    def _handle_option_clicked(self, option_text: str):
        if "paste" in option_text.lower():
            self._paste_into_chat()
            return
        self._send_chat_message(option_text)

    def _open_web_chat(self):
        """Starts local Flask chatbot server in background and opens web browser."""
        if not getattr(self, "_web_server_started", False):
            try:
                from chatbot_server import run_server
                t = threading.Thread(target=run_server, kwargs={"port": 5000}, daemon=True, name="WebChatServer")
                t.start()
                self._web_server_started = True
                time.sleep(0.4)
            except Exception as e:
                print(f"[PhishGuard] Web server note: {e}")

        webbrowser.open("http://127.0.0.1:5000")
        messagebox.showinfo("Web Assistant Opened", "PhishGuard AI Cybersecurity Assistant opened in your default web browser at:\nhttp://127.0.0.1:5000")

    # =========================================================================
    # TAB 1: SCANNER
    # =========================================================================
    def _setup_scanner_tab(self):
        """Build Scanner interface."""
        parent = self.tab_scanner

        # Input Card
        input_card = ctk.CTkFrame(parent, fg_color="#0F172A", corner_radius=10)
        input_card.pack(fill="x", padx=10, pady=(10, 8))

        prompt_lbl = ctk.CTkLabel(
            input_card,
            text="Paste any suspicious URL or full SMS / Email message below:",
            font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
            text_color="#E2E8F0"
        )
        prompt_lbl.pack(anchor="w", padx=16, pady=(12, 6))

        # Text entry and action buttons row
        entry_row = ctk.CTkFrame(input_card, fg_color="transparent")
        entry_row.pack(fill="x", padx=16, pady=(0, 8))

        self.url_entry = ctk.CTkEntry(
            entry_row,
            placeholder_text="e.g. https://paypal.com.verify-billing.xyz/login.php or full text with links...",
            font=ctk.CTkFont(family="Consolas", size=12),
            height=42,
            fg_color="#1E293B",
            border_color="#334155"
        )
        self.url_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))
        self.url_entry.bind("<Return>", lambda event: self.scan_input_url())

        btn_paste = ctk.CTkButton(
            entry_row,
            text="📋 Paste",
            width=80,
            height=42,
            fg_color="#334155",
            hover_color="#475569",
            command=self._paste_into_entry
        )
        btn_paste.pack(side="left", padx=(0, 6))

        btn_clear = ctk.CTkButton(
            entry_row,
            text="✕ Clear",
            width=70,
            height=42,
            fg_color="#334155",
            hover_color="#475569",
            command=self._clear_entry
        )
        btn_clear.pack(side="left", padx=(0, 10))

        btn_scan = ctk.CTkButton(
            entry_row,
            text="⚡ ANALYZE URL",
            font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
            width=140,
            height=42,
            fg_color="#2563EB",
            hover_color="#1D4ED8",
            command=self.scan_input_url
        )
        btn_scan.pack(side="left")

        # Quick Demo Buttons Row
        sample_row = ctk.CTkFrame(input_card, fg_color="transparent")
        sample_row.pack(fill="x", padx=16, pady=(0, 12))

        sample_lbl = ctk.CTkLabel(
            sample_row,
            text="Quick Test Samples:",
            font=ctk.CTkFont(family="Segoe UI", size=11),
            text_color="#94A3B8"
        )
        sample_lbl.pack(side="left", padx=(0, 8))

        samples = [
            ("🟢 Safe Google", "https://www.google.com"),
            ("🔴 Homoglyph Spoof", "https://www.g00gle.com/search"),
            ("🔴 Subdomain Phish", "http://paypal.com.verify-billing-user.xyz/signin"),
            ("🟠 IP Host URL", "http://192.168.1.55/bank-auth/"),
            ("🔴 SMS Delivery Scam", "Your package is held! Click http://dhl-express-tracking.club/claim to pay shipping fee.")
        ]

        for text, url in samples:
            btn = ctk.CTkButton(
                sample_row,
                text=text,
                font=ctk.CTkFont(size=10),
                height=24,
                fg_color="#1E293B",
                hover_color="#334155",
                command=lambda u=url: self._load_sample(u)
            )
            btn.pack(side="left", padx=3)

        # Scrollable Results Container
        self.results_scroll = ctk.CTkScrollableFrame(parent, fg_color="transparent")
        self.results_scroll.pack(fill="both", expand=True, padx=6, pady=4)

        # Initial Empty State Placeholder
        self._show_empty_scanner_state()

    def _show_empty_scanner_state(self):
        """Displays initial greeting and prompt in scanner tab."""
        for child in self.results_scroll.winfo_children():
            child.destroy()

        placeholder = ctk.CTkFrame(self.results_scroll, fg_color="#0F172A", corner_radius=10)
        placeholder.pack(fill="both", expand=True, padx=10, pady=20)

        icon = ctk.CTkLabel(placeholder, text="🔍", font=ctk.CTkFont(size=48))
        icon.pack(pady=(40, 10))

        title = ctk.CTkLabel(
            placeholder,
            text="Ready to Inspect URLs",
            font=ctk.CTkFont(family="Segoe UI", size=18, weight="bold"),
            text_color="#F8FAFC"
        )
        title.pack(pady=(0, 6))

        desc = ctk.CTkLabel(
            placeholder,
            text="Paste a link from an email or SMS, or test with the sample buttons above.\nWith Background Guard enabled, copying any URL or hovering over links will automatically trigger live analysis.",
            font=ctk.CTkFont(family="Segoe UI", size=12),
            text_color="#94A3B8",
            justify="center"
        )
        desc.pack(pady=(0, 40))

    def _paste_into_entry(self):
        try:
            txt = pyperclip.paste()
            if txt:
                self.url_entry.delete(0, tk.END)
                self.url_entry.insert(0, txt.strip())
        except Exception:
            pass

    def _clear_entry(self):
        self.url_entry.delete(0, tk.END)
        self._show_empty_scanner_state()

    def _load_sample(self, sample_url: str):
        self.url_entry.delete(0, tk.END)
        self.url_entry.insert(0, sample_url)
        self.scan_input_url()

    def scan_input_url(self):
        """Trigger analysis on current entry text."""
        raw_text = self.url_entry.get().strip()
        if not raw_text:
            messagebox.showinfo("Input Required", "Please enter or paste a URL to analyze.")
            return

        # Perform analysis
        resolve_shortener = self.settings.get("resolve_shorteners", True)
        result = self.detector.analyze(raw_text, resolve_shortener=resolve_shortener)
        self.display_analysis_result(result)

        # Save to history
        self._add_to_history(result)

    def display_analysis_result(self, result: dict):
        """Render the complete forensic analysis breakdown in the scanner tab."""
        self.current_result = result
        for child in self.results_scroll.winfo_children():
            child.destroy()

        score = result.get("score", 0)
        verdict = result.get("verdict", "UNKNOWN")
        badge_color = result.get("badge_color", "#43A047")
        summary = result.get("summary", "")
        reasons = result.get("reasons", [])
        threat_tags = result.get("threat_tags", [])
        details = result.get("details", {})
        target_url = result.get("url", "")

        # 1. Top Hero Verdict Banner
        hero_card = ctk.CTkFrame(self.results_scroll, fg_color="#0F172A", corner_radius=12, border_width=2, border_color=badge_color)
        hero_card.pack(fill="x", padx=10, pady=(6, 10))

        hero_top = ctk.CTkFrame(hero_card, fg_color="transparent")
        hero_top.pack(fill="x", padx=16, pady=(14, 6))

        verdict_badge = ctk.CTkLabel(
            hero_top,
            text=f"  {verdict}  ",
            font=ctk.CTkFont(family="Segoe UI", size=16, weight="bold"),
            fg_color=badge_color,
            text_color="#FFFFFF",
            corner_radius=8,
            height=34
        )
        verdict_badge.pack(side="left")

        score_text = ctk.CTkLabel(
            hero_top,
            text=f"Threat Score: {score}/100",
            font=ctk.CTkFont(family="Segoe UI", size=16, weight="bold"),
            text_color="#F8FAFC"
        )
        score_text.pack(side="right")

        # Threat Score Progress Bar
        bar_frame = ctk.CTkFrame(hero_card, fg_color="transparent")
        bar_frame.pack(fill="x", padx=16, pady=4)

        progress_val = score / 100.0
        bar = ctk.CTkProgressBar(bar_frame, height=12, corner_radius=6, progress_color=badge_color, fg_color="#334155")
        bar.set(progress_val)
        bar.pack(fill="x")

        # Summary text
        summary_lbl = ctk.CTkLabel(
            hero_card,
            text=summary,
            font=ctk.CTkFont(family="Segoe UI", size=13),
            text_color="#E2E8F0",
            anchor="w",
            justify="left",
            wraplength=850
        )
        summary_lbl.pack(fill="x", padx=16, pady=(10, 14))

        # Threat Tags Row
        if threat_tags:
            tag_card = ctk.CTkFrame(self.results_scroll, fg_color="#0F172A", corner_radius=10)
            tag_card.pack(fill="x", padx=10, pady=(0, 10))

            tag_inner = ctk.CTkFrame(tag_card, fg_color="transparent")
            tag_inner.pack(fill="x", padx=14, pady=10)

            tag_title = ctk.CTkLabel(
                tag_inner,
                text="Detected Threat Vectors:",
                font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
                text_color="#94A3B8"
            )
            tag_title.pack(side="left", padx=(0, 10))

            for tag in threat_tags:
                t_lbl = ctk.CTkLabel(
                    tag_inner,
                    text=f" {tag} ",
                    font=ctk.CTkFont(size=11, weight="bold"),
                    fg_color="#334155",
                    text_color="#38BDF8",
                    corner_radius=4,
                    height=22
                )
                t_lbl.pack(side="left", padx=4)

        # 2-Column Section: Reasons List vs Technical Forensic Breakdown
        grid_row = ctk.CTkFrame(self.results_scroll, fg_color="transparent")
        grid_row.pack(fill="x", padx=10, pady=(0, 10))

        # Left Column: Threat Reasons
        left_col = ctk.CTkFrame(grid_row, fg_color="#0F172A", corner_radius=10)
        left_col.pack(side="left", fill="both", expand=True, padx=(0, 6))

        r_title = ctk.CTkLabel(
            left_col,
            text="🔍 Security Assessment Findings",
            font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
            text_color="#F8FAFC"
        )
        r_title.pack(anchor="w", padx=14, pady=(12, 6))

        for r in reasons:
            item_lbl = ctk.CTkLabel(
                left_col,
                text=f"• {r}",
                font=ctk.CTkFont(family="Segoe UI", size=12),
                text_color="#CBD5E1",
                anchor="w",
                justify="left",
                wraplength=460
            )
            item_lbl.pack(fill="x", padx=16, pady=4)

        left_col.pack_configure(pady=(0, 12))

        # Right Column: Technical Details
        right_col = ctk.CTkFrame(grid_row, fg_color="#0F172A", corner_radius=10)
        right_col.pack(side="right", fill="both", expand=True, padx=(6, 0))

        t_title = ctk.CTkLabel(
            right_col,
            text="⚙️ URL Technical Forensics",
            font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
            text_color="#F8FAFC"
        )
        t_title.pack(anchor="w", padx=14, pady=(12, 8))

        detail_items = [
            ("Protocol", details.get("scheme", "").upper()),
            ("Host / Domain", details.get("hostname", "")),
            ("Registered Domain", details.get("registered_domain", "")),
            ("Subdomain", details.get("subdomain", "(none)")),
            ("Top-Level Domain (TLD)", f".{details.get('tld', '')}"),
            ("Path", details.get("path", "/")),
            ("Query Parameters", details.get("query", "(none)")),
            ("Resolved IP", details.get("resolved_ip", "N/A"))
        ]

        if details.get("unshortened_url"):
            detail_items.append(("Expanded Target", details.get("unshortened_url")))

        for label, val in detail_items:
            row = ctk.CTkFrame(right_col, fg_color="transparent")
            row.pack(fill="x", padx=14, pady=3)

            lbl_name = ctk.CTkLabel(
                row,
                text=f"{label}:",
                font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
                text_color="#94A3B8",
                width=120,
                anchor="w"
            )
            lbl_name.pack(side="left")

            val_str = str(val)
            if len(val_str) > 36:
                val_str = val_str[:33] + "..."
            lbl_val = ctk.CTkLabel(
                row,
                text=val_str,
                font=ctk.CTkFont(family="Consolas", size=11),
                text_color="#38BDF8",
                anchor="w"
            )
            lbl_val.pack(side="left", fill="x", expand=True)

        right_col.pack_configure(pady=(0, 12))

        # Bottom Actions Bar
        actions_card = ctk.CTkFrame(self.results_scroll, fg_color="#0F172A", corner_radius=10)
        actions_card.pack(fill="x", padx=10, pady=(0, 14))

        act_inner = ctk.CTkFrame(actions_card, fg_color="transparent")
        act_inner.pack(fill="x", padx=14, pady=10)

        btn_copy_rep = ctk.CTkButton(
            act_inner,
            text="📋 Copy Security Report",
            font=ctk.CTkFont(size=12),
            fg_color="#334155",
            hover_color="#475569",
            command=self._copy_security_report
        )
        btn_copy_rep.pack(side="left", padx=(0, 10))

        reg_domain = details.get("registered_domain", "")
        if reg_domain:
            btn_add_white = ctk.CTkButton(
                act_inner,
                text=f"➕ Whitelist '{reg_domain}'",
                font=ctk.CTkFont(size=11),
                fg_color="#10B981",
                hover_color="#059669",
                command=lambda: self._add_to_whitelist(reg_domain)
            )
            btn_add_white.pack(side="left", padx=(0, 10))

            btn_add_black = ctk.CTkButton(
                act_inner,
                text=f"⛔ Blacklist '{reg_domain}'",
                font=ctk.CTkFont(size=11),
                fg_color="#EF4444",
                hover_color="#DC2626",
                command=lambda: self._add_to_blacklist(reg_domain)
            )
            btn_add_black.pack(side="left")

    def _copy_security_report(self):
        if not self.current_result:
            return
        res = self.current_result
        lines = [
            "=== PhishGuard AI Security Report ===",
            f"Target URL: {res.get('url', '')}",
            f"Verdict: {res.get('verdict', '')} (Risk Score: {res.get('score', 0)}/100)",
            f"Threat Level: {res.get('threat_level', '')}",
            "",
            "Reasons:",
            "\n".join(f"- {r}" for r in res.get("reasons", [])),
            "",
            f"Analyzed by PhishGuard AI at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
        ]
        text_rep = "\n".join(lines)
        pyperclip.copy(text_rep)
        messagebox.showinfo("Report Copied", "Security report copied to your clipboard!")

    # =========================================================================
    # TAB 2: LIVE GUARD & BACKGROUND SETTINGS
    # =========================================================================
    def _setup_guard_tab(self):
        """Build Live Guard configuration settings."""
        parent = self.tab_guard

        card = ctk.CTkScrollableFrame(parent, fg_color="transparent")
        card.pack(fill="both", expand=True, padx=10, pady=10)

        # 1. Master Background Service Card
        m_frame = ctk.CTkFrame(card, fg_color="#0F172A", corner_radius=10)
        m_frame.pack(fill="x", pady=6)

        m_top = ctk.CTkFrame(m_frame, fg_color="transparent")
        m_top.pack(fill="x", padx=16, pady=(14, 6))

        m_title = ctk.CTkLabel(
            m_top,
            text="🛡️ Background Running & System Tray Protection",
            font=ctk.CTkFont(family="Segoe UI", size=14, weight="bold"),
            text_color="#F8FAFC"
        )
        m_title.pack(side="left")

        self.sw_master_guard = ctk.CTkSwitch(
            m_top,
            text="Enable Background Service",
            font=ctk.CTkFont(size=12, weight="bold"),
            command=self._apply_guard_settings
        )
        if self.settings.get("background_guard_enabled", True):
            self.sw_master_guard.select()
        else:
            self.sw_master_guard.deselect()
        self.sw_master_guard.pack(side="right")

        m_desc = ctk.CTkLabel(
            m_frame,
            text="Allows PhishGuard to run silently in the background (Windows System Tray). Closing the main window keeps background link detection active.",
            font=ctk.CTkFont(size=12),
            text_color="#94A3B8",
            wraplength=800,
            justify="left"
        )
        m_desc.pack(anchor="w", padx=16, pady=(0, 14))

        # 2. Hover Inspector Setting Card
        h_frame = ctk.CTkFrame(card, fg_color="#0F172A", corner_radius=10)
        h_frame.pack(fill="x", pady=6)

        h_top = ctk.CTkFrame(h_frame, fg_color="transparent")
        h_top.pack(fill="x", padx=16, pady=(14, 6))

        h_title = ctk.CTkLabel(
            h_top,
            text="🖱️ Mouse Cursor Hover Inspector",
            font=ctk.CTkFont(family="Segoe UI", size=14, weight="bold"),
            text_color="#F8FAFC"
        )
        h_title.pack(side="left")

        self.sw_hover = ctk.CTkSwitch(
            h_top,
            text="Active",
            font=ctk.CTkFont(size=12),
            command=self._apply_guard_settings
        )
        if self.settings.get("hover_inspector_enabled", True):
            self.sw_hover.select()
        else:
            self.sw_hover.deselect()
        self.sw_hover.pack(side="right")

        h_desc = ctk.CTkLabel(
            h_frame,
            text="When your mouse cursor hovers over any URL or link in an email, browser, or SMS application, PhishGuard immediately inspects the link and renders a floating popup right at your cursor.",
            font=ctk.CTkFont(size=12),
            text_color="#94A3B8",
            wraplength=800,
            justify="left"
        )
        h_desc.pack(anchor="w", padx=16, pady=(0, 10))

        # Dwell Slider
        dwell_row = ctk.CTkFrame(h_frame, fg_color="transparent")
        dwell_row.pack(fill="x", padx=16, pady=(0, 14))

        self.dwell_val_lbl = ctk.CTkLabel(
            dwell_row,
            text=f"Hover Dwell Time: {self.settings.get('hover_dwell_time_ms', 300)} ms",
            font=ctk.CTkFont(size=12),
            text_color="#E2E8F0"
        )
        self.dwell_val_lbl.pack(side="left", padx=(0, 20))

        self.dwell_slider = ctk.CTkSlider(
            dwell_row,
            from_=200,
            to=1000,
            number_of_steps=16,
            command=self._on_dwell_slider_change
        )
        self.dwell_slider.set(self.settings.get("hover_dwell_time_ms", 300))
        self.dwell_slider.pack(side="left", fill="x", expand=True)

        # 3. Clipboard Sentinel Setting Card
        c_frame = ctk.CTkFrame(card, fg_color="#0F172A", corner_radius=10)
        c_frame.pack(fill="x", pady=6)

        c_top = ctk.CTkFrame(c_frame, fg_color="transparent")
        c_top.pack(fill="x", padx=16, pady=(14, 6))

        c_title = ctk.CTkLabel(
            c_top,
            text="📋 Smart Clipboard Sentinel (Email & SMS Copy Detection)",
            font=ctk.CTkFont(family="Segoe UI", size=14, weight="bold"),
            text_color="#F8FAFC"
        )
        c_title.pack(side="left")

        self.sw_clipboard = ctk.CTkSwitch(
            c_top,
            text="Active",
            font=ctk.CTkFont(size=12),
            command=self._apply_guard_settings
        )
        if self.settings.get("clipboard_sentinel_enabled", True):
            self.sw_clipboard.select()
        else:
            self.sw_clipboard.deselect()
        self.sw_clipboard.pack(side="right")

        c_desc = ctk.CTkLabel(
            c_frame,
            text="Whenever you copy (Ctrl+C or right click copy) text or links from an SMS, email, or website, PhishGuard extracts the link and shows the floating threat HUD at your cursor.",
            font=ctk.CTkFont(size=12),
            text_color="#94A3B8",
            wraplength=800,
            justify="left"
        )
        c_desc.pack(anchor="w", padx=16, pady=(0, 14))

        # 4. Pop-up & Audio Preferences Card
        p_frame = ctk.CTkFrame(card, fg_color="#0F172A", corner_radius=10)
        p_frame.pack(fill="x", pady=6)

        p_title = ctk.CTkLabel(
            p_frame,
            text="🔔 Notifications & Audio Alerts",
            font=ctk.CTkFont(family="Segoe UI", size=14, weight="bold"),
            text_color="#F8FAFC"
        )
        p_title.pack(anchor="w", padx=16, pady=(14, 8))

        row1 = ctk.CTkFrame(p_frame, fg_color="transparent")
        row1.pack(fill="x", padx=16, pady=4)

        self.sw_sound = ctk.CTkSwitch(
            row1,
            text="Play Warning Audio Tone on Malicious / Suspicious URLs",
            command=self._apply_guard_settings
        )
        if self.settings.get("play_sound_alert", True):
            self.sw_sound.select()
        else:
            self.sw_sound.deselect()
        self.sw_sound.pack(side="left")

        row2 = ctk.CTkFrame(p_frame, fg_color="transparent")
        row2.pack(fill="x", padx=16, pady=4)

        self.sw_show_safe = ctk.CTkSwitch(
            row2,
            text="Show Cursor HUD for Safe URLs (if off, only alerts on Suspicious/Fake links)",
            command=self._apply_guard_settings
        )
        if self.settings.get("show_popup_for_safe_urls", True):
            self.sw_show_safe.select()
        else:
            self.sw_show_safe.deselect()
        self.sw_show_safe.pack(side="left")

        row3 = ctk.CTkFrame(p_frame, fg_color="transparent")
        row3.pack(fill="x", padx=16, pady=(6, 14))

        self.popup_dur_lbl = ctk.CTkLabel(
            row3,
            text=f"Popup Auto-dismiss Duration: {self.settings.get('popup_duration_sec', 6)}s",
            font=ctk.CTkFont(size=12),
            text_color="#E2E8F0"
        )
        self.popup_dur_lbl.pack(side="left", padx=(0, 20))

        self.popup_dur_slider = ctk.CTkSlider(
            row3,
            from_=3,
            to=15,
            number_of_steps=12,
            command=self._on_popup_dur_change
        )
        self.popup_dur_slider.set(self.settings.get("popup_duration_sec", 6))
        self.popup_dur_slider.pack(side="left", fill="x", expand=True)

    def _on_dwell_slider_change(self, val):
        ms = int(val)
        self.dwell_val_lbl.configure(text=f"Hover Dwell Time: {ms} ms")
        self.settings["hover_dwell_time_ms"] = ms
        self._apply_guard_settings()

    def _on_popup_dur_change(self, val):
        sec = int(val)
        self.popup_dur_lbl.configure(text=f"Popup Auto-dismiss Duration: {sec}s")
        self.settings["popup_duration_sec"] = sec
        self._apply_guard_settings()

    def _apply_guard_settings(self):
        """Update active settings from UI."""
        self.settings["background_guard_enabled"] = bool(self.sw_master_guard.get())
        self.settings["hover_inspector_enabled"] = bool(self.sw_hover.get())
        self.settings["clipboard_sentinel_enabled"] = bool(self.sw_clipboard.get())
        self.settings["play_sound_alert"] = bool(self.sw_sound.get())
        self.settings["show_popup_for_safe_urls"] = bool(self.sw_show_safe.get())

        save_settings(self.settings)

        # Update guard state
        if self.settings["background_guard_enabled"]:
            if not self.background_guard.is_active():
                self.background_guard.start()
            self.guard_status_label.configure(text="● Live Guard: ACTIVE", text_color="#10B981")
            self.guard_switch.select()
            self.tray.update_status(True)
        else:
            if self.background_guard.is_active():
                self.background_guard.stop()
            self.guard_status_label.configure(text="○ Live Guard: OFF", text_color="#94A3B8")
            self.guard_switch.deselect()
            self.tray.update_status(False)

        self.background_guard.update_settings(self.settings)

    def _on_guard_switch_toggled(self):
        val = bool(self.guard_switch.get())
        if val:
            self.sw_master_guard.select()
        else:
            self.sw_master_guard.deselect()
        self._apply_guard_settings()

    # =========================================================================
    # TAB 3: SCAN HISTORY
    # =========================================================================
    def _setup_history_tab(self):
        parent = self.tab_history

        top_bar = ctk.CTkFrame(parent, fg_color="#0F172A", corner_radius=10)
        top_bar.pack(fill="x", padx=10, pady=(10, 6))

        h_title = ctk.CTkLabel(
            top_bar,
            text="Recent URL Security Scans",
            font=ctk.CTkFont(family="Segoe UI", size=14, weight="bold"),
            text_color="#F8FAFC"
        )
        h_title.pack(side="left", padx=16, pady=12)

        btn_clear_hist = ctk.CTkButton(
            top_bar,
            text="Clear All History",
            font=ctk.CTkFont(size=11),
            fg_color="#334155",
            hover_color="#EF4444",
            command=self._clear_history
        )
        btn_clear_hist.pack(side="right", padx=16, pady=12)

        self.history_scroll = ctk.CTkScrollableFrame(parent, fg_color="transparent")
        self.history_scroll.pack(fill="both", expand=True, padx=6, pady=4)

        self._refresh_history_ui()

    def _refresh_history_ui(self):
        for child in self.history_scroll.winfo_children():
            child.destroy()

        if not self.history:
            empty_lbl = ctk.CTkLabel(
                self.history_scroll,
                text="No scan history yet. Scanned URLs will appear here.",
                font=ctk.CTkFont(size=13),
                text_color="#94A3B8"
            )
            empty_lbl.pack(pady=40)
            return

        for item in self.history:
            card = ctk.CTkFrame(self.history_scroll, fg_color="#0F172A", corner_radius=8)
            card.pack(fill="x", padx=10, pady=4)

            inner = ctk.CTkFrame(card, fg_color="transparent")
            inner.pack(fill="x", padx=12, pady=8)

            badge_col = item.get("badge_color", "#43A047")
            verdict_badge = ctk.CTkLabel(
                inner,
                text=f" {item.get('verdict', 'SAFE')} ",
                font=ctk.CTkFont(size=11, weight="bold"),
                fg_color=badge_col,
                text_color="#FFFFFF",
                corner_radius=4,
                height=22
            )
            verdict_badge.pack(side="left", padx=(0, 10))

            url_txt = item.get("url", "")
            if len(url_txt) > 55:
                url_txt = url_txt[:52] + "..."
            u_lbl = ctk.CTkLabel(
                inner,
                text=url_txt,
                font=ctk.CTkFont(family="Consolas", size=11),
                text_color="#38BDF8",
                anchor="w"
            )
            u_lbl.pack(side="left", fill="x", expand=True)

            time_lbl = ctk.CTkLabel(
                inner,
                text=item.get("timestamp", ""),
                font=ctk.CTkFont(size=10),
                text_color="#64748B"
            )
            time_lbl.pack(side="right", padx=(10, 10))

            btn_rescan = ctk.CTkButton(
                inner,
                text="Re-Analyze",
                font=ctk.CTkFont(size=10),
                width=75,
                height=24,
                fg_color="#1E293B",
                hover_color="#334155",
                command=lambda u=item.get("url", ""): self._reanalyze_from_history(u)
            )
            btn_rescan.pack(side="right")

    def _reanalyze_from_history(self, url: str):
        self.tabview.set("🛡️ URL Scanner")
        self.url_entry.delete(0, tk.END)
        self.url_entry.insert(0, url)
        self.scan_input_url()

    def _add_to_history(self, result: dict):
        entry = {
            "url": result.get("url", ""),
            "verdict": result.get("verdict", "SAFE"),
            "score": result.get("score", 0),
            "badge_color": result.get("badge_color", "#43A047"),
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
        # Prepend
        self.history.insert(0, entry)
        self.history = self.history[:100]
        save_history(self.history)
        self._refresh_history_ui()

    def _clear_history(self):
        if messagebox.askyesno("Clear History", "Are you sure you want to clear all scan history?"):
            self.history = []
            save_history(self.history)
            self._refresh_history_ui()

    # =========================================================================
    # TAB 4: CUSTOM RULES (WHITELIST / BLACKLIST)
    # =========================================================================
    def _setup_rules_tab(self):
        parent = self.tab_rules

        container = ctk.CTkFrame(parent, fg_color="transparent")
        container.pack(fill="both", expand=True, padx=10, pady=10)

        # 2-column layout for Whitelist and Blacklist
        left_box = ctk.CTkFrame(container, fg_color="#0F172A", corner_radius=10)
        left_box.pack(side="left", fill="both", expand=True, padx=(0, 6))

        right_box = ctk.CTkFrame(container, fg_color="#0F172A", corner_radius=10)
        right_box.pack(side="right", fill="both", expand=True, padx=(6, 0))

        # --- Whitelist Column ---
        w_title = ctk.CTkLabel(
            left_box,
            text="✅ Custom Trusted Whitelist",
            font=ctk.CTkFont(family="Segoe UI", size=14, weight="bold"),
            text_color="#10B981"
        )
        w_title.pack(anchor="w", padx=16, pady=(12, 4))

        w_desc = ctk.CTkLabel(
            left_box,
            text="Domains here are always rated SAFE (Risk Score: 0).",
            font=ctk.CTkFont(size=11),
            text_color="#94A3B8"
        )
        w_desc.pack(anchor="w", padx=16, pady=(0, 8))

        w_entry_row = ctk.CTkFrame(left_box, fg_color="transparent")
        w_entry_row.pack(fill="x", padx=16, pady=(0, 8))

        self.w_entry = ctk.CTkEntry(w_entry_row, placeholder_text="example.org", height=32)
        self.w_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))

        w_add_btn = ctk.CTkButton(
            w_entry_row,
            text="Add",
            width=60,
            height=32,
            fg_color="#10B981",
            hover_color="#059669",
            command=self._add_whitelist_from_entry
        )
        w_add_btn.pack(side="left")

        self.whitelist_scroll = ctk.CTkScrollableFrame(left_box, fg_color="#1E293B", corner_radius=8)
        self.whitelist_scroll.pack(fill="both", expand=True, padx=16, pady=(0, 14))

        # --- Blacklist Column ---
        b_title = ctk.CTkLabel(
            right_box,
            text="⛔ Custom Phishing Blacklist",
            font=ctk.CTkFont(family="Segoe UI", size=14, weight="bold"),
            text_color="#EF4444"
        )
        b_title.pack(anchor="w", padx=16, pady=(12, 4))

        b_desc = ctk.CTkLabel(
            right_box,
            text="Domains here are always flagged as CRITICAL THREAT (100%).",
            font=ctk.CTkFont(size=11),
            text_color="#94A3B8"
        )
        b_desc.pack(anchor="w", padx=16, pady=(0, 8))

        b_entry_row = ctk.CTkFrame(right_box, fg_color="transparent")
        b_entry_row.pack(fill="x", padx=16, pady=(0, 8))

        self.b_entry = ctk.CTkEntry(b_entry_row, placeholder_text="evil-site.xyz", height=32)
        self.b_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))

        b_add_btn = ctk.CTkButton(
            b_entry_row,
            text="Add",
            width=60,
            height=32,
            fg_color="#EF4444",
            hover_color="#DC2626",
            command=self._add_blacklist_from_entry
        )
        b_add_btn.pack(side="left")

        self.blacklist_scroll = ctk.CTkScrollableFrame(right_box, fg_color="#1E293B", corner_radius=8)
        self.blacklist_scroll.pack(fill="both", expand=True, padx=16, pady=(0, 14))

        self._refresh_rules_ui()

    def _refresh_rules_ui(self):
        # Refresh Whitelist
        for child in self.whitelist_scroll.winfo_children():
            child.destroy()
        w_list = self.settings.get("custom_whitelist", [])
        if not w_list:
            lbl = ctk.CTkLabel(self.whitelist_scroll, text="No custom domains added yet.", font=ctk.CTkFont(size=11), text_color="#64748B")
            lbl.pack(pady=10)
        else:
            for item in w_list:
                row = ctk.CTkFrame(self.whitelist_scroll, fg_color="#0F172A", corner_radius=6)
                row.pack(fill="x", pady=2, padx=2)
                t_lbl = ctk.CTkLabel(row, text=f"• {item}", font=ctk.CTkFont(family="Consolas", size=11), text_color="#E2E8F0")
                t_lbl.pack(side="left", padx=8, pady=4)
                del_btn = ctk.CTkButton(
                    row, text="✕", width=22, height=22, fg_color="transparent", hover_color="#334155", text_color="#EF4444",
                    command=lambda d=item: self._remove_from_whitelist(d)
                )
                del_btn.pack(side="right", padx=6)

        # Refresh Blacklist
        for child in self.blacklist_scroll.winfo_children():
            child.destroy()
        b_list = self.settings.get("custom_blacklist", [])
        if not b_list:
            lbl = ctk.CTkLabel(self.blacklist_scroll, text="No custom domains added yet.", font=ctk.CTkFont(size=11), text_color="#64748B")
            lbl.pack(pady=10)
        else:
            for item in b_list:
                row = ctk.CTkFrame(self.blacklist_scroll, fg_color="#0F172A", corner_radius=6)
                row.pack(fill="x", pady=2, padx=2)
                t_lbl = ctk.CTkLabel(row, text=f"• {item}", font=ctk.CTkFont(family="Consolas", size=11), text_color="#E2E8F0")
                t_lbl.pack(side="left", padx=8, pady=4)
                del_btn = ctk.CTkButton(
                    row, text="✕", width=22, height=22, fg_color="transparent", hover_color="#334155", text_color="#EF4444",
                    command=lambda d=item: self._remove_from_blacklist(d)
                )
                del_btn.pack(side="right", padx=6)

    def _add_whitelist_from_entry(self):
        val = self.w_entry.get().strip().lower()
        if val:
            self._add_to_whitelist(val)
            self.w_entry.delete(0, tk.END)

    def _add_to_whitelist(self, domain: str):
        domain = domain.lower().replace("http://", "").replace("https://", "").strip("/")
        w = self.settings.get("custom_whitelist", [])
        if domain not in w:
            w.append(domain)
            self.settings["custom_whitelist"] = w
            save_settings(self.settings)
            self.detector.custom_whitelist.add(domain)
            self._refresh_rules_ui()
            messagebox.showinfo("Rule Added", f"'{domain}' added to your Custom Whitelist.")

    def _remove_from_whitelist(self, domain: str):
        w = self.settings.get("custom_whitelist", [])
        if domain in w:
            w.remove(domain)
            self.settings["custom_whitelist"] = w
            save_settings(self.settings)
            self.detector.custom_whitelist.discard(domain)
            self._refresh_rules_ui()

    def _add_blacklist_from_entry(self):
        val = self.b_entry.get().strip().lower()
        if val:
            self._add_to_blacklist(val)
            self.b_entry.delete(0, tk.END)

    def _add_to_blacklist(self, domain: str):
        domain = domain.lower().replace("http://", "").replace("https://", "").strip("/")
        b = self.settings.get("custom_blacklist", [])
        if domain not in b:
            b.append(domain)
            self.settings["custom_blacklist"] = b
            save_settings(self.settings)
            self.detector.custom_blacklist.add(domain)
            self._refresh_rules_ui()
            messagebox.showinfo("Rule Added", f"'{domain}' added to your Custom Blacklist.")

    def _remove_from_blacklist(self, domain: str):
        b = self.settings.get("custom_blacklist", [])
        if domain in b:
            b.remove(domain)
            self.settings["custom_blacklist"] = b
            save_settings(self.settings)
            self.detector.custom_blacklist.discard(domain)
            self._refresh_rules_ui()

    # =========================================================================
    # TAB 5: PHISHING DEFENSE GUIDE
    # =========================================================================
    def _setup_guide_tab(self):
        parent = self.tab_guide
        scroll = ctk.CTkScrollableFrame(parent, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=10, pady=10)

        guides = [
            (
                "📱 SMS Phishing (Smishing) Defense",
                [
                    "• Fake Package Notifications: SMS claiming DHL, FedEx, or USPS needs unpaid customs fees or address updates. Always visit official apps directly.",
                    "• Bank KYC Alerts: Messages urging you to update bank credentials or KYC within 24 hours to avoid account suspension are 99% fraudulent.",
                    "• Shortened Links: Attackers use bit.ly or tinyurl in SMS to disguise suspicious domain names. PhishGuard automatically unmasks their destinations."
                ]
            ),
            (
                "🔍 Homoglyphs & Typosquatting Tricks",
                [
                    "• Character Swaps: 'paypa1.com' (digit 1 instead of letter l), 'g00gle.com' (digit 0 instead of letter o), 'arnazon.com' ('rn' looks like 'm').",
                    "• Unicode Punycode: Cyrillic letters that look identical to English (like 'а' vs 'a') create fake URLs like 'xn--...'. PhishGuard immediately flags these."
                ]
            ),
            (
                "🎭 Subdomain Deception",
                [
                    "• How It Works: Attackers register 'evil-domain.com' and create subdomains like 'paypal.com.account-verify.evil-domain.com'.",
                    "• Look at the true Registered Domain (the last two parts before the path). That reveals who actually owns the site."
                ]
            ),
            (
                "🛡️ Best Practices for Everyday Browsing",
                [
                    "• Keep PhishGuard running in the background. Move your mouse over any suspicious link or copy it to trigger instant popups.",
                    "• Never enter passwords or card info on sites with plain 'http://' or high-risk TLDs (.xyz, .top, .cam)."
                ]
            )
        ]

        for title, points in guides:
            card = ctk.CTkFrame(scroll, fg_color="#0F172A", corner_radius=10)
            card.pack(fill="x", pady=6)

            t_lbl = ctk.CTkLabel(card, text=title, font=ctk.CTkFont(family="Segoe UI", size=14, weight="bold"), text_color="#38BDF8")
            t_lbl.pack(anchor="w", padx=16, pady=(12, 6))

            for pt in points:
                p_lbl = ctk.CTkLabel(card, text=pt, font=ctk.CTkFont(size=12), text_color="#CBD5E1", wraplength=800, justify="left")
                p_lbl.pack(anchor="w", padx=16, pady=2)

            card.pack_configure(pady=(0, 6))

    # =========================================================================
    # EVENT DISPATCH & BACKGROUND HANDLERS
    # =========================================================================
    def on_background_threat_detected(self, x: int, y: int, analysis_data: dict, source: str):
        """Called by background thread when a URL is hovered or copied."""
        # Must schedule on main Tkinter UI thread
        self.root.after(0, lambda: self._show_popup_on_ui(x, y, analysis_data))

    def on_cursor_moved_away(self):
        """Called by background thread when cursor moves away from the link."""
        self.root.after(0, self.cursor_hud.hide)

    def _show_popup_on_ui(self, x: int, y: int, analysis_data: dict):
        """Display the floating tooltip near cursor on main thread."""
        dur = self.settings.get("popup_duration_sec", 6)
        play_sound = self.settings.get("play_sound_alert", True)
        self.cursor_hud.show(x, y, analysis_data, duration_sec=dur, play_sound=play_sound)

    def open_full_report_from_hud(self, analysis_data: dict):
        """Action from Cursor Popup: bring main window up and show analysis."""
        self.restore_window_from_tray()
        self.tabview.set("🛡️ URL Scanner")
        self.url_entry.delete(0, tk.END)
        self.url_entry.insert(0, analysis_data.get("url", ""))
        self.display_analysis_result(analysis_data)
        self._add_to_history(analysis_data)

    def scan_clipboard_action(self):
        """Action triggered from System Tray or shortcut."""
        try:
            txt = pyperclip.paste()
            if txt:
                self.restore_window_from_tray()
                self.tabview.set("🛡️ URL Scanner")
                self.url_entry.delete(0, tk.END)
                self.url_entry.insert(0, txt.strip())
                self.scan_input_url()
        except Exception:
            pass

    def toggle_guard_from_tray(self):
        cur = self.settings.get("background_guard_enabled", True)
        self.sw_master_guard.select() if not cur else self.sw_master_guard.deselect()
        self._apply_guard_settings()

    def restore_window_from_tray(self):
        """Bring window out of minimized state and show on top."""
        self.root.after(0, self._restore_window_impl)

    def _restore_window_impl(self):
        self.root.deiconify()
        self.root.lift()
        self.root.attributes("-topmost", True)
        self.root.after(200, lambda: self.root.attributes("-topmost", False))

    def on_window_close_clicked(self):
        """Handle window close 'X' button."""
        if self.settings.get("background_guard_enabled", True):
            # Minimize to tray instead of quitting
            self.root.withdraw()
            print("[PhishGuard] Minimized to Windows System Tray. Background Guard continues to protect you.")
        else:
            self.quit_application()

    def quit_application(self):
        """Full exit routine."""
        print("[PhishGuard] Shutting down application...")
        if self.background_guard:
            self.background_guard.stop()
        if self.tray:
            self.tray.stop()
        self.cursor_hud.hide()
        self.root.destroy()
        sys.exit(0)
