from rules import analyze_heuristics, check_brand_spoofing, extract_upi_ids, extract_urls


def test_extract_urls():
    text = "Visit http://bit.ly/fake-kyc or www.example.com for details."
    urls = extract_urls(text)
    assert "http://bit.ly/fake-kyc" in urls
    assert "www.example.com" in urls


def test_extract_upi_ids():
    text = "Send fee to hr.pay@ybl and email us at support@gmail.com"
    upis = extract_upi_ids(text)
    assert upis == ["hr.pay@ybl"]


def test_brand_spoofing_detection():
    flags = check_brand_spoofing("sbi-kyc-update.xyz")
    assert len(flags) == 1
    assert "SBI" in flags[0]
    assert check_brand_spoofing("sbi.co.in") == []


def test_scam_message_scores_high():
    msg = (
        "URGENT: Your account will be BLOCKED within 24 hours! "
        "Update your KYC immediately at http://sbi-kyc-update.xyz/verify and share OTP."
    )
    res = analyze_heuristics(msg)
    assert res["heuristic_score"] >= 60
    assert len(res["heuristic_flags"]) >= 3


def test_safe_message_scores_low():
    msg = "Hey, let's meet tomorrow at 6 PM to study Python together."
    res = analyze_heuristics(msg)
    assert res["heuristic_score"] == 0
    assert res["heuristic_flags"] == []
