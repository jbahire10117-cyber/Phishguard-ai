"""
System Tray Manager for PhishGuard AI.
Provides background minimization and quick context menu controls.
"""

import threading
from PIL import Image, ImageDraw
import pystray


def create_shield_icon(is_active: bool = True):
    """Draw a 64x64 shield icon dynamically with PIL."""
    size = (64, 64)
    image = Image.new("RGBA", size, (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)

    # Background shield shape
    # Points for a sleek shield: top-left, top-right, bottom-center tip
    shield_color = (16, 185, 129, 255) if is_active else (148, 163, 184, 255) # Green / Grey
    border_color = (255, 255, 255, 240)

    points = [
        (12, 10),
        (52, 10),
        (52, 34),
        (32, 56),
        (12, 34)
    ]
    draw.polygon(points, fill=shield_color, outline=border_color, width=2)

    # Checkmark inside shield if active
    if is_active:
        check_points = [
            (22, 30),
            (29, 38),
            (44, 22)
        ]
        draw.line(check_points, fill=(255, 255, 255, 255), width=4)
    else:
        # Cross inside shield if inactive
        draw.line([(22, 22), (42, 42)], fill=(255, 255, 255, 255), width=3)
        draw.line([(42, 22), (22, 42)], fill=(255, 255, 255, 255), width=3)

    return image


class TrayManager:
    """Manages the Windows notification system tray icon and menu."""

    def __init__(self, on_show_window, on_toggle_guard, on_scan_clipboard, on_exit):
        self.on_show_window = on_show_window
        self.on_toggle_guard = on_toggle_guard
        self.on_scan_clipboard = on_scan_clipboard
        self.on_exit = on_exit

        self.icon = None
        self._thread = None
        self.is_active = True

    def start(self):
        """Start the system tray icon in a dedicated daemon thread."""
        image = create_shield_icon(self.is_active)
        menu = pystray.Menu(
            pystray.MenuItem("🛡️ PhishGuard AI (Active)", lambda: None, enabled=False),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Open Dashboard", self._action_show),
            pystray.MenuItem("Scan Clipboard Now", self._action_scan_clipboard),
            pystray.MenuItem("Toggle Background Guard", self._action_toggle_guard),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Exit Completely", self._action_exit)
        )

        self.icon = pystray.Icon("PhishGuard", image, "PhishGuard AI - Fake URL Detector", menu=menu)
        self._thread = threading.Thread(target=self.icon.run, daemon=True, name="SystemTrayThread")
        self._thread.start()

    def update_status(self, is_active: bool):
        """Update icon appearance based on active state."""
        self.is_active = is_active
        if self.icon:
            self.icon.icon = create_shield_icon(is_active)

    def _action_show(self, icon, item):
        if self.on_show_window:
            self.on_show_window()

    def _action_scan_clipboard(self, icon, item):
        if self.on_scan_clipboard:
            self.on_scan_clipboard()

    def _action_toggle_guard(self, icon, item):
        if self.on_toggle_guard:
            self.on_toggle_guard()

    def _action_exit(self, icon, item):
        if self.icon:
            self.icon.stop()
        if self.on_exit:
            self.on_exit()

    def stop(self):
        """Stop tray icon."""
        if self.icon:
            try:
                self.icon.stop()
            except Exception:
                pass
