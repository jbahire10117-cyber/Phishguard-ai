"""
Interactive hover diagnostic test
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

def extract_all_text_from_ctrl_and_ancestors(ctrl):
    texts = []
    curr = ctrl
    depth = 0
    while curr and depth < 4:
        # Check Name
        try:
            if curr.Name:
                texts.append(curr.Name)
        except Exception:
            pass
        # Check Legacy
        try:
            leg = curr.GetLegacyIAccessiblePattern()
            if leg:
                if leg.Value: texts.append(leg.Value)
                if leg.Description: texts.append(leg.Description)
                if leg.Help: texts.append(leg.Help)
        except Exception:
            pass
        # Check ValuePattern
        try:
            val = curr.GetValuePattern()
            if val and val.Value: texts.append(val.Value)
        except Exception:
            pass
        # Check HelpText
        try:
            if hasattr(curr, "HelpText") and curr.HelpText:
                texts.append(curr.HelpText)
        except Exception:
            pass

        try:
            curr = curr.GetParentControl()
        except Exception:
            break
        depth += 1
    return " ".join(texts)

print("Starting 5-second test with UIAutomationInitializerInThread...")
with auto.UIAutomationInitializerInThread():
    ctrl = auto.ControlFromCursor()
    print("Detected control:", ctrl)
    if ctrl:
        full_text = extract_all_text_from_ctrl_and_ancestors(ctrl)
        print("Extracted text:", full_text)
        print("Extracted URLs:", extract_urls(full_text))

print("Success!")
