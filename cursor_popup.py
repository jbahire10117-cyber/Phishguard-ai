"""
Floating Cursor Pop-up HUD for PhishGuard AI.
Displays real-time threat verdicts right next to the user's cursor.
Uses a non-activating topmost window so it never steals focus from the active app.
"""

import sys
import tkinter as tk
import customtkinter as ctk
import winsound
import ctypes
from typing import Optional, Callable, Dict, Any

user32 = ctypes.windll.user32
GWL_EXSTYLE = -20
WS_EX_NOACTIVATE = 0x08000000
WS_EX_TOPMOST = 0x00000008


class CursorPopupHUD:
    """
    Manages the floating, borderless tooltip window positioned at the cursor coordinates.
    """

    def __init__(self, root: tk.Tk, on_open_report: Optional[Callable[[Dict[str, Any]], None]] = None):
        self.root = root
        self.on_open_report = on_open_report
        self.window: Optional[tk.Toplevel] = None
        self._auto_close_id = None
        self._current_data: Optional[Dict[str, Any]] = None
        self.popup_x = 0
        self.popup_y = 0

    def show(self, x: int, y: int, analysis_data: Dict[str, Any], duration_sec: int = 6, play_sound: bool = True):
        """Display the HUD popup at the given cursor (x, y) coordinates."""
        self._current_data = analysis_data
        self.popup_x = x
        self.popup_y = y

        # Cancel any previous auto-close timer
        if self._auto_close_id:
            try:
                self.root.after_cancel(self._auto_close_id)
            except Exception:
                pass
            self._auto_close_id = None

        # Play sound if threat is suspicious or fake
        if play_sound and analysis_data.get("score", 0) >= 25:
            try:
                if analysis_data.get("score", 0) >= 65:
                    winsound.MessageBeep(winsound.MB_ICONHAND)
                else:
                    winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
            except Exception:
                pass

        # Close existing popup if already showing
        if self.window is not None:
            try:
                self.window.destroy()
            except Exception:
                pass
            self.window = None

        # Create frameless native top-level window
        self.window = tk.Toplevel(self.root)
        self.window.overrideredirect(True)
        self.window.configure(bg="#0F172A")

        # Apply topmost and non-activate style so it doesn't steal focus
        self.window.attributes("-topmost", True)
        try:
            hwnd = self.window.winfo_id()
            parent_hwnd = user32.GetParent(hwnd) or hwnd
            style = user32.GetWindowLongW(parent_hwnd, GWL_EXSTYLE)
            user32.SetWindowLongW(parent_hwnd, GWL_EXSTYLE, style | WS_EX_NOACTIVATE | WS_EX_TOPMOST)
        except Exception:
            pass

        score = analysis_data.get("score", 0)
        verdict = analysis_data.get("verdict", "UNKNOWN")
        badge_color = analysis_data.get("badge_color", "#10B981")
        target_url = analysis_data.get("url", "")
        reasons = analysis_data.get("reasons", [])

        # Color schemes based on Safe vs Risk
        if score >= 65:
            header_title = "🚨 RISK: PHISHING DETECTED!"
            header_bg = "#EF4444"
            header_fg = "#FFFFFF"
            border_col = "#EF4444"
            status_text = "DANGEROUS / FAKE URL"
        elif score >= 25:
            header_title = "⚠️ RISK: SUSPICIOUS URL"
            header_bg = "#F59E0B"
            header_fg = "#000000"
            border_col = "#F59E0B"
            status_text = "UNTRUSTED / PROCEED WITH CAUTION"
        else:
            header_title = "🛡️ SAFE: TRUSTED URL"
            header_bg = "#10B981"
            header_fg = "#FFFFFF"
            border_col = "#10B981"
            status_text = "VERIFIED SAFE"

        # Outer container frame with risk-colored border
        container = ctk.CTkFrame(
            self.window,
            fg_color="#1E293B",
            corner_radius=10,
            border_width=2,
            border_color=border_col
        )
        container.pack(fill="both", expand=True, padx=2, pady=2)

        # 1. Top Prominent Verdict Banner
        banner_frame = ctk.CTkFrame(container, fg_color=header_bg, corner_radius=6, height=32)
        banner_frame.pack(fill="x", padx=8, pady=(8, 6))
        banner_frame.pack_propagate(False)

        verdict_lbl = ctk.CTkLabel(
            banner_frame,
            text=f" {header_title} ",
            font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
            text_color=header_fg
        )
        verdict_lbl.pack(side="left", padx=8)

        score_lbl = ctk.CTkLabel(
            banner_frame,
            text=f"Threat: {score}% ",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            text_color=header_fg
        )
        score_lbl.pack(side="right", padx=8)

        # 2. Target URL Display Box
        url_box = ctk.CTkFrame(container, fg_color="#0F172A", corner_radius=6)
        url_box.pack(fill="x", padx=8, pady=3)

        display_url = target_url
        if len(display_url) > 54:
            display_url = display_url[:51] + "..."

        url_label = ctk.CTkLabel(
            url_box,
            text=display_url,
            font=ctk.CTkFont(family="Consolas", size=11, weight="bold"),
            text_color="#38BDF8",
            anchor="w"
        )
        url_label.pack(fill="x", padx=8, pady=4)

        # 3. Security Findings / Reasons
        reasons_frame = ctk.CTkFrame(container, fg_color="transparent")
        reasons_frame.pack(fill="x", padx=8, pady=(2, 6))

        display_reasons = reasons[:2] if reasons else [status_text]
        for r in display_reasons:
            clean_r = r
            if len(clean_r) > 65:
                clean_r = clean_r[:62] + "..."
            r_lbl = ctk.CTkLabel(
                reasons_frame,
                text=f"• {clean_r}",
                font=ctk.CTkFont(family="Segoe UI", size=11),
                text_color="#CBD5E1",
                anchor="w",
                justify="left"
            )
            r_lbl.pack(fill="x", padx=4, pady=1)

        # 4. Action Buttons Footer
        btn_frame = ctk.CTkFrame(container, fg_color="transparent")
        btn_frame.pack(fill="x", padx=8, pady=(3, 8))

        btn_view_report = ctk.CTkButton(
            btn_frame,
            text="🔍 Full Security Report",
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            fg_color="#2563EB",
            hover_color="#1D4ED8",
            height=26,
            command=self._handle_open_report
        )
        btn_view_report.pack(side="left", fill="x", expand=True, padx=(0, 6))

        btn_dismiss = ctk.CTkButton(
            btn_frame,
            text="✕ Dismiss",
            font=ctk.CTkFont(family="Segoe UI", size=11),
            fg_color="#334155",
            hover_color="#475569",
            height=26,
            width=70,
            command=self.hide
        )
        btn_dismiss.pack(side="right")

        # Geometry & Screen Positioning
        self.window.update_idletasks()
        popup_width = max(380, self.window.winfo_reqwidth())
        popup_height = self.window.winfo_reqheight()

        screen_width = self.window.winfo_screenwidth()
        screen_height = self.window.winfo_screenheight()

        target_x = x + 18
        target_y = y + 18

        # Flip horizontally or vertically if near screen edges
        if target_x + popup_width > screen_width - 15:
            target_x = max(10, x - popup_width - 15)
        if target_y + popup_height > screen_height - 40:
            target_y = max(10, y - popup_height - 15)

        self.window.geometry(f"{popup_width}x{popup_height}+{target_x}+{target_y}")
        self.window.lift()
        self.window.attributes("-topmost", True)
        self.window.update()

        # Auto-dismiss timer
        if duration_sec > 0:
            self._auto_close_id = self.root.after(duration_sec * 1000, self.hide)

    def _handle_open_report(self):
        """Restore main app, pass data, and dismiss popup."""
        data = self._current_data
        self.hide()
        if self.on_open_report and data:
            self.on_open_report(data)

    def is_showing(self) -> bool:
        return self.window is not None and self.window.winfo_exists()

    def hide(self):
        """Dismiss the HUD popup."""
        if self._auto_close_id:
            try:
                self.root.after_cancel(self._auto_close_id)
            except Exception:
                pass
            self._auto_close_id = None

        if self.window is not None:
            try:
                self.window.destroy()
            except Exception:
                pass
            self.window = None
