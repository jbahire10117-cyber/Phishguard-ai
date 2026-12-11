# 🛡️ PhishGuard AI — Desktop Phishing Detector & Cybersecurity Assistant

PhishGuard AI is an advanced cybersecurity application featuring:
1. **🤖 Interactive Cybersecurity Assistant (Chatbot)** — Guided link triage, contextual risk analysis, and emergency incident-response containment.
2. **🛡️ URL Scanner Dashboard** — Deep technical forensic breakdown with 0–100% Threat Risk scoring.
3. **🖱️ Live Mouse Hover Inspector** — Real-time pop-up HUD appearing at your cursor when you hover over links in emails, browsers, or chat.
4. **📋 Smart Clipboard Sentinel** — Instant alert when copying links from SMS or emails.
5. **🌐 Web Chat Interface & REST API** — Modern responsive HTML/CSS/JS chat UI powered by Flask.

---

## 🤖 Cybersecurity Assistant (Chatbot)

Instead of just raw scanning, **PhishGuard AI – Your Cybersecurity Assistant** guides users through a 5-stage interactive workflow:

* **Stage 1: Welcome & User Intention**
  * `1. 🔍 Check a suspicious URL`
  * `2. 🌐 Check whether a website is safe`
  * `3. 🚨 I clicked a suspicious link!` (Emergency Incident Response)
  * `4. 📚 Learn about phishing attacks`
* **Stage 2: Context Gathering**
  * Asks where the link was received: *WhatsApp, Email, SMS, Instagram/Facebook, Other*.
  * Asks what the message claims: *Bank/KYC verification, Prize/Lottery, Job offer, Account suspension, Package delivery*.
* **Stage 3: Deep Technical Analysis**
  * Evaluates homoglyphs, brand spoofing, subdomain depth, direct IP hostnames, URL shortener resolution, dangerous extensions, and live DNS resolution.
  * Merges technical signals with contextual urgency (e.g. SMS claim of Bank KYC + unverified domain = High Risk!).
* **Stage 4: Structured Scan Report**
  * Threat score (e.g., `92/100`), Risk level badge, potential warning signs, and concrete security recommendations.
* **Stage 5: Follow-Up & Incident Response**
  * *"Why is this URL suspicious?"* breakdown.
  * Step-by-step containment triage if the user already clicked or entered credentials.

---

## 🚨 Incident Response Mode

If a user clicks a malicious link, the chatbot activates emergency containment:
1. **Credential Exposure Check**: Guides immediate password reset on the official service, enabling MFA, and session revocation.
2. **Financial / OTP Compromise Check**: Advises immediate 24/7 bank fraud helpline reporting and card/account freezing.
3. **Malware / Download Check**: Recommends network isolation, file deletion without opening, and deep Windows Defender scan.
4. **App Installation Check**: Safe mode removal and permission auditing.
*(PhishGuard AI never asks users to input real passwords, OTPs, or financial numbers).*

---

## 🚀 How to Run

### 1. Launch Main Desktop Application (with Built-In Chatbot Tab)
Double-click:
```
C:\Users\ahire\.gemini\antigravity\scratch\phishguard_app\start_phishguard.bat
```
Or run from terminal:
```powershell
cd C:\Users\ahire\.gemini\antigravity\scratch\phishguard_app
python main.py
```
*The chatbot is the very first tab: **`🤖 AI Cyber Assistant`**!*

### 2. Launch Standalone Web Chat Assistant
Double-click:
```
C:\Users\ahire\.gemini\antigravity\scratch\phishguard_app\start_web_assistant.bat
```
Or run from terminal:
```powershell
python chatbot_server.py
```
Then visit: **`http://127.0.0.1:5000`** in any web browser.

---

## 📂 Architecture Overview

```
phishguard_app/
├── chatbot_engine.py         # 5-Stage Conversational State Machine & Incident Response
├── chatbot_server.py         # Flask REST API backend for Web Chat
├── web_chat/
│   ├── index.html            # Cyber-styled web chat interface
│   ├── style.css             # Cyberpunk dark mode styling
│   └── app.js                # Frontend chat logic & quick-reply pills
├── gui.py                    # CustomTkinter Desktop GUI with AI Assistant Tab
├── detector.py               # Multi-vector heuristic phishing detection engine
├── cursor_popup.py           # Real-time hovering cursor HUD pop-up
├── background_guard.py       # Background hover & clipboard monitoring threads
├── tray_manager.py           # Windows system tray controller
├── config.py                 # Threat intelligence datasets & settings
├── start_phishguard.bat      # Desktop app batch launcher
├── start_web_assistant.bat   # Web chat assistant batch launcher
└── demo_links.html           # Interactive link test page
```
