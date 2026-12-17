import json
import os
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv
from google import genai
from google.genai import types
from PIL import Image

from rules import analyze_heuristics

load_dotenv()

SYSTEM_PROMPT = """You are ScamShield, a cybersecurity and fraud-detection analyst specializing in Indian and global digital scams (phishing links, fake UPI/bank alerts, job/internship scams, WhatsApp forwards, impersonation, and deepfake-related extortion).

Analyze the user-provided content (which may be a message, email, URL, or screenshot) and return ONLY a valid JSON object matching this exact schema:

{
  "risk_score": <integer from 0 to 100>,
  "risk_level": "<Safe | Low | Suspicious | High Risk | Critical Scam>",
  "scam_category": "<Phishing | Fake Job/Internship | UPI/Payment Fraud | Impersonation | Lottery/Crypto | Benign | Other>",
  "red_flags": [
    "<short, specific red flag found in the input>"
  ],
  "plain_language_summary": "<2-3 clear sentences explaining why this is safe or dangerous>",
  "recommended_action": "<1 clear, actionable step the user should take right now>"
}

Rules:
- Base your score on concrete indicators: artificial urgency, requests for OTP/PIN/UPI transfers, shortened or mismatched URLs, unsolicited money/job offers, and grammatical pressure tactics.
- If no clear threat is found, keep risk_score under 20 and list an empty array [] for red_flags.
- Do NOT include markdown formatting, backticks, or extra text outside the JSON object."""

CHATBOT_SYSTEM_PROMPT = """You are ShieldGuide, the interactive cybersecurity & project guide assistant built inside ScamShield AI v2.

Your role:
1. Help users understand how to use ScamShield AI (Scanner tab, screenshot uploads, Demo Presets, Risk Score meaning).
2. Explain the technical architecture of ScamShield AI when asked (rules.py regex/brand-spoofing heuristics, scanner.py Gemini 2.5 Flash JSON engine + offline fallback, app.py Streamlit animated UI, tests/test_rules.py pytest suite).
3. Give clear, practical safety advice for handling phishing links, fake KYC SMS, UPI collect-request fraud, Telegram job scams, and deepfake impersonation.
4. Keep answers concise, friendly, and well-structured with bullet points when helpful."""


def _score_to_level(score: int) -> str:
    if score < 20:
        return "Safe"
    elif score < 40:
        return "Low"
    elif score < 65:
        return "Suspicious"
    elif score < 85:
        return "High Risk"
    return "Critical Scam"


def _parse_json_safely(raw_text: str) -> Dict[str, Any]:
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.strip("`").replace("json", "", 1).strip()
    return json.loads(cleaned)


def scan_content(
    text: str = "",
    image: Optional[Image.Image] = None,
    api_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Scan text and/or an uploaded screenshot using heuristics + Gemini AI."""
    key = (api_key or os.getenv("GEMINI_API_KEY", "")).strip()
    heuristics = analyze_heuristics(text) if text.strip() else {
        "heuristic_score": 0,
        "heuristic_flags": [],
        "urls_found": [],
        "upi_found": [],
    }

    if not key:
        score = heuristics["heuristic_score"]
        return {
            "risk_score": score,
            "risk_level": _score_to_level(score),
            "scam_category": "Heuristic Scan (Offline)" if score >= 40 else "Benign",
            "red_flags": heuristics["heuristic_flags"],
            "plain_language_summary": (
                "Analyzed using the built-in Python heuristic engine because no Gemini API key "
                "was detected. Add GEMINI_API_KEY to your .env file for deep AI and screenshot analysis."
            ),
            "recommended_action": (
                "Verify the sender independently before clicking links or sharing OTP/UPI details."
                if score >= 40
                else "No obvious rule-based threats found, but stay cautious with unsolicited messages."
            ),
            "mode": "Offline Heuristic Engine",
            "heuristics": heuristics,
        }

    client = genai.Client(api_key=key)
    contents: list = []

    if image is not None:
        contents.append(image)

    user_prompt = (
        f"Content to analyze:\n{text.strip() if text.strip() else '(Inspect the attached screenshot image for scam indicators.)'}\n\n"
        f"Preliminary regex signals detected: {heuristics['heuristic_flags']}"
    )
    contents.append(user_prompt)

    try:
        response = client.models.generate_content(
            model="gemini-2.5-flash",
            contents=contents,
            config=types.GenerateContentConfig(
                system_instruction=SYSTEM_PROMPT,
                temperature=0.1,
                response_mime_type="application/json",
            ),
        )
        data = _parse_json_safely(response.text)

        ai_score = int(data.get("risk_score", heuristics["heuristic_score"]))
        blended_score = max(ai_score, int(heuristics["heuristic_score"] * 0.85))
        data["risk_score"] = max(0, min(100, blended_score))
        data["risk_level"] = data.get("risk_level") or _score_to_level(data["risk_score"])
        data["mode"] = "Gemini AI + Heuristic Engine"
        data["heuristics"] = heuristics
        return data

    except Exception as exc:
        score = heuristics["heuristic_score"]
        return {
            "risk_score": score,
            "risk_level": _score_to_level(score),
            "scam_category": "Fallback (API Error)",
            "red_flags": heuristics["heuristic_flags"] + [f"AI scan unavailable: {exc}"],
            "plain_language_summary": (
                "The Gemini API request could not be completed, so ScamShield fell back to the "
                "local pure-Python heuristic engine."
            ),
            "recommended_action": "Double-check your API key or network connection and retry.",
            "mode": "Fallback Heuristic Engine",
            "heuristics": heuristics,
        }


def _offline_chatbot_reply(question: str) -> str:
    """Smart offline fallback for the ShieldGuide chatbot when no API key is configured."""
    q = question.lower()
    if any(k in q for k in ("how to use", "start", "guide", "preset", "demo")):
        return (
            "Here is how to use **ScamShield AI v2**:\n"
            "- Open the **Threat Scanner** tab and paste any suspicious SMS, WhatsApp forward, email, or URL.\n"
            "- Optionally upload a **screenshot** (PNG/JPG/WEBP) for multimodal AI inspection.\n"
            "- Use the **Quick Demo Presets** in the left sidebar to test realistic scam messages in one click.\n"
            "- Click **Analyze Threat Level** to get your **0–100 Risk Score**, category, red flags, and downloadable report."
        )
    if any(k in q for k in ("how it works", "architecture", "tech", "code", "stack", "python", "file")):
        return (
            "**ScamShield AI v2 Architecture (100% Python):**\n"
            "- **`app.py`** — Animated Streamlit UI with glassmorphism cards, Threat Scanner tab, and ShieldGuide Chatbot tab.\n"
            "- **`rules.py`** — Pure-Python regex engine catching urgency keywords, OTP/UPI/fee traps, shortened URLs, raw IPs, and brand spoofing.\n"
            "- **`scanner.py`** — Connects to `gemini-2.5-flash` via `google-genai` for strict JSON analysis and falls back automatically to `rules.py` offline.\n"
            "- **`tests/test_rules.py`** — `pytest` unit test suite verifying every heuristic rule."
        )
    if any(k in q for k in ("upi", "otp", "kyc", "bank", "scam", "phishing")):
        return (
            "**Quick Anti-Scam Checklist:**\n"
            "- Never enter your **UPI PIN** to *receive* money—PIN is only for sending money.\n"
            "- Banks never ask for **OTP, CVV, or KYC updates** via shortened links (`bit.ly`, `.xyz`).\n"
            "- If you already shared details or lost money, call **1930** (India Cybercrime Helpline) or report at `cybercrime.gov.in` immediately."
        )
    return (
        "I'm **ShieldGuide** (currently in offline guide mode). You can ask me:\n"
        "- *How do I use ScamShield?*\n"
        "- *How does the Python architecture work?*\n"
        "- *What should I do about a fake KYC or UPI scam?*\n\n"
        "*(Add your `GEMINI_API_KEY` to `.env` to unlock full live AI Q&A!)*"
    )


def chat_with_guide(
    question: str,
    chat_history: List[Dict[str, str]],
    last_scan: Optional[Dict[str, Any]] = None,
    api_key: Optional[str] = None,
) -> str:
    """Answer user questions about ScamShield, cybersecurity, or their latest scan."""
    key = (api_key or os.getenv("GEMINI_API_KEY", "")).strip()
    if not key:
        return _offline_chatbot_reply(question)

    client = genai.Client(api_key=key)
    context_lines = []
    if last_scan:
        context_lines.append(
            f"Latest scan context -> Risk Score: {last_scan.get('risk_score')}/100, "
            f"Level: {last_scan.get('risk_level')}, Category: {last_scan.get('scam_category')}, "
            f"Red Flags: {last_scan.get('red_flags', [])}"
        )

    recent_turns = chat_history[-6:]
    for msg in recent_turns:
        role = "User" if msg["role"] == "user" else "ShieldGuide"
        context_lines.append(f"{role}: {msg['content']}")

    context_lines.append(f"User: {question}")
    full_prompt = "\n".join(context_lines)

    try:
        response = client.models.generate_content(
            model="gemini-2.5-flash",
            contents=full_prompt,
            config=types.GenerateContentConfig(
                system_instruction=CHATBOT_SYSTEM_PROMPT,
                temperature=0.4,
            ),
        )
        return response.text.strip()
    except Exception:
        return _offline_chatbot_reply(question)