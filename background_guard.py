"""
Background Protection Guard for PhishGuard AI.
Monitors both:
1. Mouse Cursor Hover (inspects UI element under cursor when hovering over links)
2. System Clipboard (instant detection when copying links from SMS/Emails)
"""

import time
import threading
import ctypes
from ctypes import wintypes
import pyperclip
import uiautomation as auto

from detector import URLDetector, extract_urls

user32 = ctypes.windll.user32


class POINT(ctypes.Structure):
    _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]


def get_current_cursor_pos():
    """Get current global mouse cursor position (x, y)."""
    pt = POINT()
    user32.GetCursorPos(ctypes.byref(pt))
    return pt.x, pt.y


def extract_url_from_uia_control(ctrl) -> str:
    """
    Exhaustively extracts any URL from a UIAutomation control, its ancestors,
    its legacy accessible values (Edge/Chrome/Outlook hrefs), and its children.
    """
    if not ctrl:
        return ""

    curr = ctrl
    depth = 0
    checked_texts = []

    # 1. Walk up the ancestor tree (up to 4 levels)
    while curr and depth < 4:
        # Check Name property
        try:
            name = curr.Name
            if name:
                checked_texts.append(name)
        except Exception:
            pass

        # Check Legacy IAccessible Pattern (Crucial for Edge, Chrome, Outlook, Word hyperlinks)
        try:
            leg = curr.GetLegacyIAccessiblePattern()
            if leg:
                if leg.Value:
                    checked_texts.append(leg.Value)
                if leg.Description:
                    checked_texts.append(leg.Description)
                if leg.Help:
                    checked_texts.append(leg.Help)
        except Exception:
            pass

        # Check Value Pattern
        try:
            val = curr.GetValuePattern()
            if val and val.Value:
                checked_texts.append(val.Value)
        except Exception:
            pass

        # Check HelpText
        try:
            if hasattr(curr, "HelpText") and curr.HelpText:
                checked_texts.append(curr.HelpText)
        except Exception:
            pass

        # If curr is a Hyperlink, also check its immediate children
        try:
            type_name = (curr.ControlTypeName or "").lower()
            if "hyperlink" in type_name or "link" in type_name:
                for child in curr.GetChildren():
                    if child and child.Name:
                        checked_texts.append(child.Name)
        except Exception:
            pass

        # Walk to parent
        try:
            curr = curr.GetParentControl()
        except Exception:
            break
        depth += 1

    # Check active tooltip on screen (Outlook, Thunderbird, Web apps show URLs in tooltips)
    try:
        tt = auto.ToolTipControl(searchDepth=1)
        if tt.Exists(0, 0) and tt.Name:
            checked_texts.append(tt.Name)
    except Exception:
        pass

    # Search all collected texts for valid URLs
    for txt in checked_texts:
        found = extract_urls(txt)
        if found:
            return found[0]

    return ""


class BackgroundGuard:
    """
    Background daemon service that runs clipboard and hover inspectors.
    Dispatches threat notifications to the UI thread.
    """

    def __init__(self, detector: URLDetector, on_threat_detected, on_cursor_moved_away=None):
        self.detector = detector
        self.on_threat_detected = on_threat_detected  # callback(x, y, analysis_data, source)
        self.on_cursor_moved_away = on_cursor_moved_away

        self._running = False
        self._stop_event = threading.Event()

        # Settings
        self.clipboard_enabled = True
        self.hover_enabled = True
        self.show_safe_urls = True
        self.hover_dwell_time = 0.30  # seconds (snappy 300ms hover)
        self.play_sound = True

        # State tracking to avoid duplicate triggers
        self._last_clipboard_content = ""
        self._last_hovered_url = ""
        self._last_hover_trigger_time = 0
        self._hover_trigger_pos = (0, 0)
        self._is_popup_active = False

        # Threads
        self._clipboard_thread = None
        self._hover_thread = None

    def start(self):
        """Start the background guard threads."""
        if self._running:
            return
        self._running = True
        self._stop_event.clear()

        # Initialize clipboard baseline
        try:
            self._last_clipboard_content = pyperclip.paste() or ""
        except Exception:
            self._last_clipboard_content = ""

        self._clipboard_thread = threading.Thread(target=self._clipboard_monitor_loop, daemon=True, name="ClipboardGuard")
        self._hover_thread = threading.Thread(target=self._hover_inspector_loop, daemon=True, name="HoverGuard")

        self._clipboard_thread.start()
        self._hover_thread.start()
        print("[PhishGuard] Background Guard threads running (Hover & Clipboard).")

    def stop(self):
        """Stop background guard threads."""
        if not self._running:
            return
        self._running = False
        self._stop_event.set()
        print("[PhishGuard] Background Guard stopped.")

    def is_active(self) -> bool:
        return self._running

    def update_settings(self, settings: dict):
        """Update guard parameters dynamically."""
        self.clipboard_enabled = settings.get("clipboard_sentinel_enabled", True)
        self.hover_enabled = settings.get("hover_inspector_enabled", True)
        self.show_safe_urls = settings.get("show_popup_for_safe_urls", True)
        # Convert ms to seconds with a sensible range (200ms - 1000ms)
        ms = settings.get("hover_dwell_time_ms", 350)
        self.hover_dwell_time = max(0.2, min(1.5, ms / 1000.0))
        self.play_sound = settings.get("play_sound_alert", True)

    def _clipboard_monitor_loop(self):
        """Polls clipboard for copied text containing URLs."""
        while not self._stop_event.is_set():
            if not self.clipboard_enabled:
                time.sleep(0.4)
                continue

            try:
                current_text = pyperclip.paste()
                if current_text and current_text != self._last_clipboard_content:
                    self._last_clipboard_content = current_text
                    urls = extract_urls(current_text)
                    if urls:
                        first_url = urls[0]
                        analysis = self.detector.analyze(first_url)
                        if self.show_safe_urls or analysis["score"] >= 25:
                            cx, cy = get_current_cursor_pos()
                            self._is_popup_active = True
                            self._hover_trigger_pos = (cx, cy)
                            if self.on_threat_detected:
                                self.on_threat_detected(cx, cy, analysis, "clipboard")
            except Exception:
                pass

            time.sleep(0.35)

    def _hover_inspector_loop(self):
        """
        Monitors mouse cursor hover position.
        When cursor rests over any link for hover_dwell_time, extracts URL and triggers pop-up.
        """
        # Essential: Initialize COM apartment in this background worker thread!
        with auto.UIAutomationInitializerInThread():
            last_x, last_y = -1, -1
            dwell_start = time.time()

            while not self._stop_event.is_set():
                if not self.hover_enabled:
                    time.sleep(0.4)
                    continue

                try:
                    cur_x, cur_y = get_current_cursor_pos()
                    dist = abs(cur_x - last_x) + abs(cur_y - last_y)

                    # If cursor moved significantly (> 12 pixels)
                    if dist > 12:
                        last_x, last_y = cur_x, cur_y
                        dwell_start = time.time()

                        # Check if user moved away from an active popup
                        if self._is_popup_active:
                            pop_dist = abs(cur_x - self._hover_trigger_pos[0]) + abs(cur_y - self._hover_trigger_pos[1])
                            if pop_dist > 60:
                                self._is_popup_active = False
                                self._last_hovered_url = ""
                                if self.on_cursor_moved_away:
                                    self.on_cursor_moved_away()
                    else:
                        # Cursor is lingering/still at this position
                        elapsed = time.time() - dwell_start
                        if elapsed >= self.hover_dwell_time:
                            now = time.time()
                            ctrl = None
                            try:
                                ctrl = auto.ControlFromCursor()
                            except Exception:
                                ctrl = None

                            if ctrl:
                                found_url = extract_url_from_uia_control(ctrl)
                                if found_url:
                                    # Cooldown check: trigger if new URL or 6 seconds passed
                                    if found_url != self._last_hovered_url or (now - self._last_hover_trigger_time > 6.0):
                                        self._last_hovered_url = found_url
                                        self._last_hover_trigger_time = now
                                        self._hover_trigger_pos = (cur_x, cur_y)
                                        self._is_popup_active = True

                                        analysis = self.detector.analyze(found_url)
                                        if self.show_safe_urls or analysis["score"] >= 25:
                                            if self.on_threat_detected:
                                                self.on_threat_detected(cur_x, cur_y, analysis, "hover")

                            # Reset dwell_start forward so it doesn't poll UIA repeatedly on the exact same still position
                            dwell_start = time.time() + 1.5

                except Exception:
                    pass

                time.sleep(0.12)
