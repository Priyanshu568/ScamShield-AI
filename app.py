from datetime import datetime
import streamlit as st
from PIL import Image

from scanner import chat_with_guide, scan_content

st.set_page_config(
    page_title="ScamShield AI v2 — Fraud Detector & Guide",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Animated dark-cybersecurity CSS injected cleanly from Python
st.markdown(
    """
    <style>
    @keyframes fadeInUp {
        0% { opacity: 0; transform: translateY(18px); }
        100% { opacity: 1; transform: translateY(0); }
    }
    @keyframes gradientShift {
        0% { background-position: 0% 50%; }
        50% { background-position: 100% 50%; }
        100% { background-position: 0% 50%; }
    }
    @keyframes pulseGlow {
        0%, 100% { box-shadow: 0 0 0 0 rgba(56, 189, 248, 0.35); }
        50% { box-shadow: 0 0 22px 4px rgba(129, 140, 248, 0.28); }
    }
    @keyframes slideInLeft {
        0% { opacity: 0; transform: translateX(-16px); }
        100% { opacity: 1; transform: translateX(0); }
    }
    @keyframes shimmerBar {
        0% { background-position: -200% 0; }
        100% { background-position: 200% 0; }
    }

    .stApp {
        background: radial-gradient(circle at top right, #111b33 0%, #090d16 55%, #060911 100%);
        color: #e2e8f0;
    }

    .shield-hero {
        padding: 1.8rem 2.2rem;
        border-radius: 18px;
        background: linear-gradient(125deg, #0f172a, #1e293b, #172554, #0f172a);
        background-size: 300% 300%;
        animation: gradientShift 10s ease infinite, fadeInUp 0.6s ease-out;
        border: 1px solid rgba(56, 189, 248, 0.28);
        margin-bottom: 1.5rem;
        box-shadow: 0 12px 35px rgba(0, 0, 0, 0.45);
    }

    .shield-title {
        font-size: 2.35rem;
        font-weight: 800;
        letter-spacing: -0.025em;
        background: linear-gradient(90deg, #38bdf8, #818cf8, #c084fc, #38bdf8);
        background-size: 200% auto;
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        animation: shimmerBar 5s linear infinite;
        margin: 0;
    }

    .shield-subtitle {
        color: #94a3b8;
        font-size: 1.02rem;
        margin-top: 0.45rem;
    }

    .version-badge {
        display: inline-block;
        padding: 0.2rem 0.65rem;
        font-size: 0.72rem;
        font-weight: 700;
        border-radius: 999px;
        background: rgba(56, 189, 248, 0.15);
        border: 1px solid rgba(56, 189, 248, 0.5);
        color: #7dd3fc;
        letter-spacing: 0.06em;
        margin-bottom: 0.55rem;
        animation: pulseGlow 3s ease-in-out infinite;
    }

    .metric-card {
        background: rgba(15, 23, 42, 0.78);
        backdrop-filter: blur(10px);
        border: 1px solid rgba(148, 163, 184, 0.18);
        border-radius: 16px;
        padding: 1.3rem 1rem;
        text-align: center;
        transition: transform 0.25s ease, border-color 0.25s ease, box-shadow 0.25s ease;
        animation: fadeInUp 0.5s ease-out;
    }

    .metric-card:hover {
        transform: translateY(-4px);
        border-color: rgba(56, 189, 248, 0.55);
        box-shadow: 0 10px 26px rgba(56, 189, 248, 0.15);
    }

    .flag-item {
        background: linear-gradient(90deg, rgba(30, 41, 59, 0.95), rgba(15, 23, 42, 0.85));
        border-left: 4px solid #f43f5e;
        padding: 0.8rem 1.1rem;
        border-radius: 10px;
        margin-bottom: 0.55rem;
        font-size: 0.95rem;
        transition: transform 0.2s ease, background 0.2s ease;
        animation: slideInLeft 0.45s ease-out;
    }

    .flag-item:hover {
        transform: translateX(6px);
        background: rgba(51, 65, 85, 0.9);
    }

    .safe-box, .warn-box, .danger-box {
        border-radius: 14px;
        padding: 1.15rem 1.3rem;
        margin-top: 0.75rem;
        animation: fadeInUp 0.55s ease-out;
        backdrop-filter: blur(8px);
    }

    .safe-box {
        background-color: rgba(16, 185, 129, 0.12);
        border: 1px solid #10b981;
    }
    .warn-box {
        background-color: rgba(245, 158, 11, 0.12);
        border: 1px solid #f59e0b;
    }
    .danger-box {
        background-color: rgba(244, 63, 94, 0.12);
        border: 1px solid #f43f5e;
        animation: fadeInUp 0.55s ease-out, pulseGlow 2.8s ease-in-out infinite;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# Session State Initialization
if "history" not in st.session_state:
    st.session_state.history = []
if "input_text" not in st.session_state:
    st.session_state.input_text = ""
if "last_scan" not in st.session_state:
    st.session_state.last_scan = None
if "chat_messages" not in st.session_state:
    st.session_state.chat_messages = [
        {
            "role": "assistant",
            "content": (
                "Hi! I'm **ShieldGuide**, your built-in cybersecurity and project assistant. "
                "Ask me how **ScamShield AI v2** works, how to test a scam message, or what to do "
                "if you receive a suspicious UPI/KYC alert."
            ),
        }
    ]

SAMPLES = {
    "Fake KYC Bank SMS": (
        "URGENT: Your SBI account will be BLOCKED within 24 hours! "
        "Update your KYC immediately by clicking http://sbi-kyc-update.xyz/verify "
        "and enter the OTP sent to your phone."
    ),
    "Telegram Job Scam": (
        "Congratulations! You are selected for a Work From Home part-time job earning "
        "Rs 5000/day. Just like YouTube videos and join Telegram @task_earn_vip. "
        "Pay Rs 999 refundable registration fee to hr.pay@ybl to unlock your slot."
    ),
    "Safe Message": (
        "Hey, just reminding you that our Python study session is tomorrow at 6 PM. "
        "I pushed the updated notes to our GitHub repo."
    ),
}

# Sidebar
with st.sidebar:
    st.markdown("### ⚡ Quick Demo Presets")
    for label, sample_msg in SAMPLES.items():
        if st.button(label, use_container_width=True):
            st.session_state.input_text = sample_msg
    st.divider()
    st.markdown("### 🕒 Recent Scans")
    if not st.session_state.history:
        st.caption("No scans yet in this session.")
    else:
        for item in st.session_state.history[:5]:
            st.markdown(
                f"**{item['score']}/100** · {item['category']}  \n"
                f"<span style='color:#64748b;font-size:0.8rem;'>{item['time']} — {item['preview']}</span>",
                unsafe_allow_html=True,
            )
    st.divider()
    with st.expander("🔑 API Override (Optional)"):
        api_key = st.text_input(
            "Gemini API Key",
            type="password",
            placeholder="Reads from .env automatically",
            help="Only needed if you haven't set GEMINI_API_KEY in .env.",
        )

# Animated Hero Header
st.markdown(
    """
    <div class="shield-hero">
        <span class="version-badge">VERSION 2.0 · HYBRID AI + CHATBOT</span>
        <h1 class="shield-title">🛡️ ScamShield AI</h1>
        <p class="shield-subtitle">
            Animated, pure-Python phishing, brand-spoofing, UPI fraud, and screenshot threat detector with an interactive ShieldGuide assistant.
        </p>
    </div>
    """,
    unsafe_allow_html=True,
)

# Main Tabs
tab_scanner, tab_chatbot = st.tabs(["🔍 Threat Scanner", "🤖 ShieldGuide Assistant"])

with tab_scanner:
    col_left, col_right = st.columns([3, 2], gap="large")

    with col_left:
        st.markdown("#### Paste suspicious message, email, or URL")
        user_text = st.text_area(
            "Message Input",
            value=st.session_state.input_text,
            height=180,
            placeholder="Paste a WhatsApp forward, SMS, job offer, email, or URL here...",
            label_visibility="collapsed",
        )

    with col_right:
        st.markdown("#### Upload a screenshot (optional)")
        uploaded_file = st.file_uploader(
            "Screenshot",
            type=["png", "jpg", "jpeg", "webp"],
            label_visibility="collapsed",
        )
        uploaded_image = None
        if uploaded_file is not None:
            uploaded_image = Image.open(uploaded_file)
            st.image(uploaded_image, caption="Screenshot ready for scan", use_container_width=True)

    analyze_clicked = st.button("🔍 Analyze Threat Level", type="primary", use_container_width=True)

    if analyze_clicked:
        if not user_text.strip() and uploaded_image is None:
            st.warning("Please paste a message/URL or upload a screenshot to analyze.")
        else:
            with st.spinner("Scanning threat signatures, URLs, and AI context..."):
                result = scan_content(
                    text=user_text,
                    image=uploaded_image,
                    api_key=api_key or None,
                )

            st.session_state.last_scan = result
            score = int(result["risk_score"])
            level = result["risk_level"]
            category = result["scam_category"]
            flags = result.get("red_flags", [])

            preview = (
                (user_text.strip()[:36] + "...")
                if len(user_text.strip()) > 36
                else (user_text.strip() or "Screenshot scan")
            )
            st.session_state.history.insert(
                0,
                {
                    "score": score,
                    "category": category,
                    "time": datetime.now().strftime("%H:%M:%S"),
                    "preview": preview,
                },
            )

            if score < 20:
                st.balloons()

            st.divider()
            m1, m2, m3 = st.columns(3)
            with m1:
                st.markdown(
                    f"<div class='metric-card'><div style='color:#94a3b8;font-size:0.85rem;'>RISK SCORE</div>"
                    f"<div style='font-size:2.4rem;font-weight:800;'>{score}/100</div></div>",
                    unsafe_allow_html=True,
                )
            with m2:
                st.markdown(
                    f"<div class='metric-card'><div style='color:#94a3b8;font-size:0.85rem;'>THREAT LEVEL</div>"
                    f"<div style='font-size:1.5rem;font-weight:700;padding-top:0.5rem;'>{level}</div></div>",
                    unsafe_allow_html=True,
                )
            with m3:
                st.markdown(
                    f"<div class='metric-card'><div style='color:#94a3b8;font-size:0.85rem;'>CATEGORY</div>"
                    f"<div style='font-size:1.3rem;font-weight:700;padding-top:0.6rem;'>{category}</div></div>",
                    unsafe_allow_html=True,
                )

            st.progress(score / 100)
            st.caption(f"Engine used: **{result.get('mode', 'Hybrid')}**")

            box_class = "danger-box" if score >= 65 else ("warn-box" if score >= 35 else "safe-box")
            st.markdown(
                f"<div class='{box_class}'><strong>Analysis Summary:</strong><br>{result['plain_language_summary']}<br><br>"
                f"<strong>Recommended Action:</strong> {result['recommended_action']}</div>",
                unsafe_allow_html=True,
            )

            st.markdown("#### 🚩 Detected Red Flags")
            if flags:
                for f in flags:
                    st.markdown(f"<div class='flag-item'>• {f}</div>", unsafe_allow_html=True)
            else:
                st.success("No red flags detected in this input.")

            # Downloadable text safety report
            report_text = (
                f"SCAMSHIELD AI v2 — THREAT REPORT\n"
                f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
                f"Engine: {result.get('mode', 'Hybrid')}\n"
                f"Risk Score: {score}/100 ({level})\n"
                f"Category: {category}\n\n"
                f"Summary:\n{result['plain_language_summary']}\n\n"
                f"Recommended Action:\n{result['recommended_action']}\n\n"
                f"Detected Red Flags:\n"
                + ("\n".join(f"- {f}" for f in flags) if flags else "- None detected")
            )
            st.download_button(
                "📥 Download Safety Report (.txt)",
                data=report_text,
                file_name=f"scamshield_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt",
                mime="text/plain",
            )

with tab_chatbot:
    st.markdown("#### Chat with ShieldGuide")
    st.caption("Ask about how to use ScamShield, its Python code architecture, your latest scan, or how to stay safe from scams.")

    # Quick suggested prompt buttons
    q_cols = st.columns(3)
    quick_q = None
    if q_cols[0].button("📖 How do I use this app?", use_container_width=True):
        quick_q = "How do I use ScamShield AI v2?"
    if q_cols[1].button("⚙️ Explain the Python stack", use_container_width=True):
        quick_q = "Explain the Python architecture and files used in ScamShield AI v2."
    if q_cols[2].button("🛡️ UPI & KYC scam tips", use_container_width=True):
        quick_q = "What should I do if I get a fake KYC or UPI scam message?"

    # Display chat history
    for message in st.session_state.chat_messages:
        with st.chat_message(message["role"]):
            st.markdown(message["content"])

    typed_q = st.chat_input("Ask ShieldGuide anything about ScamShield or online scams...")
    prompt = quick_q or typed_q

    if prompt:
        st.session_state.chat_messages.append({"role": "user", "content": prompt})
        with st.chat_message("user"):
            st.markdown(prompt)

        with st.chat_message("assistant"):
            with st.spinner("ShieldGuide is thinking..."):
                reply = chat_with_guide(
                    question=prompt,
                    chat_history=st.session_state.chat_messages[:-1],
                    last_scan=st.session_state.last_scan,
                    api_key=api_key or None,
                )
            st.markdown(reply)
        st.session_state.chat_messages.append({"role": "assistant", "content": reply})
