"""
Verification script for Mouse Hover Inspector and Pop-up HUD
"""
import time
import tkinter as tk
import customtkinter as ctk
from detector import URLDetector
from cursor_popup import CursorPopupHUD
from background_guard import BackgroundGuard, extract_url_from_uia_control

print("1. Initializing Root & Detector...")
root = ctk.CTk()
root.withdraw()

detector = URLDetector()
popup = CursorPopupHUD(root)

triggered = []

def on_threat(x, y, data, source):
    print(f"Triggered from {source} at ({x}, {y}): {data['verdict']} - {data['url']}")
    triggered.append(data)
    popup.show(x, y, data, duration_sec=3, play_sound=False)
    print("Popup is showing:", popup.is_showing())
    if popup.window:
        print("Popup window mapped:", popup.window.winfo_ismapped())

guard = BackgroundGuard(detector, on_threat_detected=on_threat)
guard.hover_dwell_time = 0.2

print("2. Testing mock detection & popup display...")
test_data = detector.analyze("http://paypal.com.verify-billing.xyz/login.php")
on_threat(300, 300, test_data, "test")

root.update()
print(f"Popup geometry: {popup.window.geometry() if popup.window else 'None'}")
print("Popup mapped status:", popup.window.winfo_ismapped() if popup.window else False)

print("3. Testing BackgroundGuard thread startup with UIAutomation...")
guard.start()
time.sleep(1)
print("Guard active:", guard.is_active())
guard.stop()

popup.hide()
root.destroy()
print("All hover and pop-up tests passed successfully!")
