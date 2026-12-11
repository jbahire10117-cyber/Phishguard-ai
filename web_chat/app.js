// PhishGuard AI - Web Cybersecurity Assistant Frontend Logic

const chatStream = document.getElementById("chat-stream");
const optionsContainer = document.getElementById("options-container");
const chatForm = document.getElementById("chat-form");
const userInput = document.getElementById("user-input");
const btnReset = document.getElementById("btn-reset");
const btnEmergency = document.getElementById("btn-emergency");
const btnPaste = document.getElementById("btn-paste-url");

// Generate or retrieve session ID
let sessionId = localStorage.getItem("phishguard_session_id");
if (!sessionId) {
    sessionId = "sess_" + Math.random().toString(36).substring(2, 11);
    localStorage.setItem("phishguard_session_id", sessionId);
}

// Markdown Formatter Helper
function formatMarkdown(text) {
    if (!text) return "";
    let html = text
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;");

    // Headers
    html = html.replace(/^### (.*$)/gim, '<h3 style="color:#38BDF8; font-size:15px; margin: 8px 0 4px;">$1</h3>');
    html = html.replace(/^## (.*$)/gim, '<h2 style="color:#F8FAFC; font-size:16px; margin: 10px 0 6px;">$1</h2>');
    
    // Bold & Italics
    html = html.replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>');
    html = html.replace(/\*(.*?)\*/g, '<em>$1</em>');
    
    // Inline Code
    html = html.replace(/`([^`]+)`/g, '<code>$1</code>');
    
    // Bullet points
    html = html.replace(/^• (.*$)/gim, '<div style="margin-left: 8px; margin-bottom: 3px;">• $1</div>');

    // Newlines
    html = html.replace(/\n\n/g, '<div style="height: 6px;"></div>');
    html = html.replace(/\n/g, '<br>');

    return html;
}

// Add Message to Stream
function appendMessage(sender, text) {
    const row = document.createElement("div");
    row.className = `message-row ${sender}`;

    const avatar = document.createElement("div");
    avatar.className = "msg-avatar";
    avatar.textContent = sender === "bot" ? "🛡️" : "👤";

    const contentBox = document.createElement("div");
    contentBox.className = "msg-content";
    contentBox.innerHTML = formatMarkdown(text);

    const time = document.createElement("div");
    time.className = "msg-time";
    const now = new Date();
    time.textContent = now.getHours().toString().padStart(2, '0') + ":" + now.getMinutes().toString().padStart(2, '0');
    contentBox.appendChild(time);

    row.appendChild(avatar);
    row.appendChild(contentBox);
    chatStream.appendChild(row);

    // Scroll to bottom
    chatStream.scrollTop = chatStream.scrollHeight;
}

// Render Quick-Reply Option Chips
function renderOptions(options) {
    optionsContainer.innerHTML = "";
    if (!options || options.length === 0) return;

    options.forEach(opt => {
        const chip = document.createElement("button");
        chip.className = "option-chip";
        if (opt.includes("🚨") || opt.includes("Emergency") || opt.includes("Clicked")) {
            chip.classList.add("danger-chip");
        }
        chip.textContent = opt;
        chip.addEventListener("click", () => {
            // If option is Paste from Clipboard
            if (opt.toLowerCase().includes("paste")) {
                handlePasteAction();
                return;
            }
            sendUserMessage(opt);
        });
        optionsContainer.appendChild(chip);
    });

    chatStream.scrollTop = chatStream.scrollHeight;
}

// Send Message to Flask API
async function sendUserMessage(msgText) {
    if (!msgText || !msgText.trim()) return;

    // Show user message in chat
    appendMessage("user", msgText);
    userInput.value = "";
    optionsContainer.innerHTML = '<div style="color:#64748B; font-size:12px; padding:6px 12px;">PhishGuard AI is analyzing...</div>';

    try {
        const response = await fetch("/api/chat/message", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                session_id: sessionId,
                message: msgText
            })
        });

        if (!response.ok) {
            throw new Error(`Server returned HTTP ${response.status}`);
        }

        const data = await response.json();
        appendMessage("bot", data.text);
        renderOptions(data.options);
    } catch (err) {
        console.error("Chat error:", err);
        appendMessage("bot", "⚠️ Connection error: Unable to reach PhishGuard AI server. Please make sure the service is running.");
        renderOptions(["🔄 Retry", "Back to Menu"]);
    }
}

// Reset Conversation
async function resetConversation() {
    optionsContainer.innerHTML = "";
    try {
        const response = await fetch("/api/chat/reset", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ session_id: sessionId })
        });
        const data = await response.json();
        chatStream.innerHTML = "";
        appendMessage("bot", data.text);
        renderOptions(data.options);
    } catch (err) {
        console.error("Reset error:", err);
    }
}

// Paste Handler
async function handlePasteAction() {
    try {
        const text = await navigator.clipboard.readText();
        if (text) {
            userInput.value = text;
            userInput.focus();
        } else {
            alert("Clipboard is empty or contains non-text content.");
        }
    } catch (e) {
        userInput.focus();
        document.execCommand("paste");
    }
}

// Event Listeners
chatForm.addEventListener("submit", (e) => {
    e.preventDefault();
    const val = userInput.value.trim();
    if (val) {
        sendUserMessage(val);
    }
});

btnReset.addEventListener("click", resetConversation);

btnEmergency.addEventListener("click", () => {
    sendUserMessage("3. 🚨 I clicked a suspicious link!");
});

btnPaste.addEventListener("click", handlePasteAction);

// Initialize on page load
window.addEventListener("DOMContentLoaded", () => {
    // Send initial greeting to launch Stage 1
    sendUserMessage("hello");
});
