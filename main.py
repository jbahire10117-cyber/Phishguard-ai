"""
Main entry point for PhishGuard AI - Fake & Phishing URL Detector.
"""

import sys
import os

# Ensure project directory is in python path
current_dir = os.path.dirname(os.path.abspath(__file__))
if current_dir not in sys.path:
    sys.path.insert(0, current_dir)

# Fix console encoding on Windows
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import customtkinter as ctk
from gui import PhishGuardGUI


def main():
    print("=" * 60)
    print("  🛡️  PhishGuard AI — Fake & Phishing URL Detector")
    print("=" * 60)
    print("Initializing Desktop Engine & Live Guard...")

    app_root = ctk.CTk()

    # Create GUI instance
    app = PhishGuardGUI(app_root)

    print("Application loaded successfully. Running event loop...")
    try:
        app_root.mainloop()
    except KeyboardInterrupt:
        print("\nExiting PhishGuard...")
        app.quit_application()


if __name__ == "__main__":
    main()
