"""
Test script to diagnose UIAutomation hover extraction
"""
import time
import ctypes
import uiautomation as auto
from detector import extract_urls

user32 = ctypes.windll.user32

class POINT(ctypes.Structure):
    _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

def get_cursor():
    pt = POINT()
    user32.GetCursorPos(ctypes.byref(pt))
    return pt.x, pt.y

def inspect_cursor():
    with auto.UIAutomationInitializerInThread():
        ctrl = auto.ControlFromCursor()
        if not ctrl:
            print("No control under cursor")
            return

        print(f"\n--- Control at {get_cursor()} ---")
        print(f"Type: {ctrl.ControlTypeName} | Class: {ctrl.ClassName} | Name: {ctrl.Name}")

        # Check legacy pattern
        try:
            leg = ctrl.GetLegacyIAccessiblePattern()
            if leg:
                print(f"Legacy Value: {leg.Value}")
                print(f"Legacy Description: {leg.Description}")
        except Exception as e:
            pass

        # Check value pattern
        try:
            val = ctrl.GetValuePattern()
            if val:
                print(f"Value: {val.Value}")
        except Exception:
            pass

        # Check parent
        try:
            parent = ctrl.GetParentControl()
            if parent:
                print(f"Parent Type: {parent.ControlTypeName} | Name: {parent.Name}")
                try:
                    pleg = parent.GetLegacyIAccessiblePattern()
                    if pleg and pleg.Value:
                        print(f"Parent Legacy Value: {pleg.Value}")
                except Exception:
                    pass
        except Exception:
            pass

print("Testing single inspection...")
inspect_cursor()
print("Done!")
