# 🛡️ ScamShield AI v2 — Pure-Python Phishing & Fraud Detector

**ScamShield AI v2** is an animated, pure-Python cybersecurity web application built with **Streamlit**, **Google Gemini API (`google-genai`)**, and a **local regex + brand-spoofing heuristic engine**. It detects phishing links, fake KYC alerts, UPI fraud, Telegram job scams, and suspicious screenshots—and includes **ShieldGuide**, an interactive chatbot that guides users through the app and explains online safety.

---

## 🎯 Why I Built This Project

Digital scams (fake KYC SMS alerts, spoofed bank links, UPI collect requests, and part-time Telegram job traps) are growing rapidly across India and globally. I built **ScamShield AI v2** to:
- Give everyday users an **instant, plain-language 0–100 risk score** before they click a link or share an OTP.
- Combine **fast, deterministic Python heuristics** with **multimodal AI reasoning** so the tool works reliably even offline.
- Showcase a complete, polished **100% Python** full-stack project with an animated UI, chatbot guide, downloadable reports, and automated `pytest` unit tests.

---

## ✨ What's New in Version 2.0

- **🤖 ShieldGuide Chatbot Tab** — Interactive AI assistant built right inside the app that answers questions about how to use ScamShield, explains the Python code architecture, reviews your latest scan context, and shares anti-scam tips (with smart offline fallback replies).
- **🎨 Animated Dark-Cybersecurity UI** — Smooth CSS keyframe animations injected directly from Python: gradient-shifting hero banner, glowing version badge, shimmering title text, hover-lifted glassmorphism metric cards, slide-in red flag alerts, and celebratory balloons for safe messages.
- **🕵️ Brand Spoofing Detection** — Expanded `rules.py` detects fake lookalike domains (e.g., `sbi-kyc-update.xyz` impersonating `sbi.co.in`, HDFC, ICICI, Paytm, PhonePe, GPay, Amazon).
- **📥 Downloadable Safety Reports** — One-click `.txt` report export containing the timestamp, risk score, category, summary, and red flags.
- **Cleaner Consumer Layout** — API key override is tucked neatly into a collapsed sidebar expander while `.env` loads automatically in the background.

---

## 🧰 Tech Stack & Why Each Tool Was Used

| Tool / Library | Why It Is Used |
| :--- | :--- |
| **Python 3.10+** | Core programming language for all logic, heuristics, AI integration, and UI. |
| **Streamlit (`streamlit`)** | Turns pure Python scripts into a responsive, interactive web app with tabs, chat UI, and file uploads—no separate HTML/CSS/JS frontend build needed. |
| **Google Gemini API (`google-genai`)** | Powers `gemini-2.5-flash` for strict JSON scam classification, screenshot OCR/vision analysis, and the ShieldGuide chatbot. |
| **Pillow (`Pillow`)** | Opens and processes uploaded screenshot images (PNG/JPG/WEBP) for multimodal scanning. |
| **Regex & `urllib.parse`** | Standard-library Python modules used in `rules.py` to extract URLs/UPI IDs and flag urgency keywords, shorteners, raw IPs, and spoofed domains locally. |
| **`python-dotenv`** | Securely loads `GEMINI_API_KEY` from a local `.env` file without hardcoding secrets in source code. |
| **`pytest`** | Automated unit testing framework validating heuristic extraction and scoring rules. |

---

## 📂 Project Structure & What Each File Does

```text
ScamShield-v2/
├── app.py               # Main Streamlit UI (animated CSS, Threat Scanner tab, ShieldGuide Chatbot tab, report export)
├── scanner.py           # Gemini 2.5 Flash API engine (strict JSON schema, blended risk scoring, chatbot logic, offline fallbacks)
├── rules.py             # Pure-Python heuristic engine (urgency/OTP regex, URL shorteners, raw IPs, UPI IDs, brand spoofing)
├── tests/
│   └── test_rules.py    # pytest unit tests covering URL extraction, UPI extraction, brand spoofing, and risk scoring
├── requirements.txt     # Python dependencies
├── .env.example         # Template for your GEMINI_API_KEY
├── .gitignore           # Excludes .env, virtual environments, and cache files from Git
└── README.md            # Complete project documentation
```

---

## 🚀 How to Run in VS Code (Windows)

1. **Extract** `ScamShield-v2.zip` and open the `ScamShield-v2` folder in **VS Code**.
2. Open the integrated terminal (`Ctrl + ~`) and install dependencies:
   ```powershell
   python -m pip install -r requirements.txt
   ```
   *(Using `python -m pip` avoids Windows Application Control issues with standalone `pip.exe`.)*
3. *(Optional)* Copy `.env.example` to `.env` and set your key:
   ```text
   GEMINI_API_KEY=your_actual_gemini_api_key
   ```
   *(Even without a key, ScamShield runs smoothly in **Offline Heuristic Engine** mode.)*
4. Launch the app:
   ```powershell
   python -m streamlit run app.py
   ```
5. Run the automated tests anytime:
   ```powershell
   pytest
   ```
