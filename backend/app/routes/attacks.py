
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.scan import Scan
from app.security.auth import get_current_user


router = APIRouter(
    prefix="/api/attacks",
    tags=["Attack Detection"]
)


# Attack categories and their observable indicators.
CATEGORY_RULES = {
    "Phishing and Credential Theft": [
        "phishing",
        "credential",
        "password",
        "login",
        "signin",
        "banking",
        "wallet",
        "embedded credentials",
        "password field",
        "account verification"
    ],
    "Fake CAPTCHA Attacks": [
        "captcha",
        "human verification",
        "verify you are human",
        "fake verification"
    ],
    "Fake Browser Update Scams": [
        "browser update",
        "update your browser",
        "chrome update",
        "firefox update",
        "fake update"
    ],
    "Fake Virus Alerts": [
        "virus detected",
        "device infected",
        "malware detected",
        "fake virus",
        "security alert",
        "antivirus warning"
    ],
    "Suspicious Redirects": [
        "redirect",
        "url shortener",
        "shortening service",
        "external form",
        "different hostname"
    ],
    "Fake Payment and OTP Collection": [
        "otp",
        "one-time password",
        "payment",
        "credit card",
        "debit card",
        "billing"
    ],
    "Tech Support Scams": [
        "tech support",
        "call support",
        "support number",
        "helpline",
        "microsoft support",
        "apple support"
    ],
    "Typosquatting and Lookalike Domains": [
        "punycode",
        "xn--",
        "lookalike",
        "typosquatting",
        "similar domain"
    ]
}


def classify_scan(scan):
    """
    Classify scan records using stronger heuristic indicators.
    These indicators do not prove that an attack occurred.
    """

    url = (scan.website_url or "").lower()
    findings_text = (scan.findings or "").lower()

    detected_categories = []

    # 1. Phishing and Credential Theft
    phishing_indicators = [
        "password input detected on an unencrypted http page",
        "a form submits data to a different domain",
        "multiple password fields detected on the same page",
        "url contains a suspicious account-verification pattern",
        "page contains urgent account-related language"
    ]

    matching_phishing_indicators = sum(
        1 for indicator in phishing_indicators
        if indicator in findings_text
    )

    # Require multiple indicators to reduce false positives.
    if matching_phishing_indicators >= 2:
        detected_categories.append("Phishing and Credential Theft")

    # 2. Fake CAPTCHA Attacks
    captcha_indicators = [
        "fake captcha",
        "fake verification",
        "suspicious captcha"
    ]

    if any(indicator in findings_text for indicator in captcha_indicators):
        detected_categories.append("Fake CAPTCHA Attacks")

    # 3. Fake Browser Update Scams
    update_indicators = [
        "fake browser update",
        "malicious browser update",
        "suspicious update prompt"
    ]

    if any(indicator in findings_text for indicator in update_indicators):
        detected_categories.append("Fake Browser Update Scams")

    # 4. Fake Virus Alerts
    virus_indicators = [
        "fake virus alert",
        "fraudulent security alert",
        "fake antivirus warning"
    ]

    if any(indicator in findings_text for indicator in virus_indicators):
        detected_categories.append("Fake Virus Alerts")

    # 5. Suspicious Redirects
    redirect_indicators = [
        "external form",
        "redirect detected",
        "url shortener",
        "shortening service"
    ]

    if any(indicator in findings_text for indicator in redirect_indicators):
        detected_categories.append("Suspicious Redirects")

    # 6. Fake Payment and OTP Collection
    payment_indicators = [
        "suspicious otp collection",
        "fraudulent payment form",
        "suspicious payment form",
        "otp theft"
    ]

    if any(indicator in findings_text for indicator in payment_indicators):
        detected_categories.append("Fake Payment and OTP Collection")

    # 7. Tech Support Scams
    support_indicators = [
        "fake tech support",
        "fraudulent support number",
        "tech support scam"
    ]

    if any(indicator in findings_text for indicator in support_indicators):
        detected_categories.append("Tech Support Scams")

    # 8. Typosquatting and Lookalike Domains
    domain_indicators = [
        "punycode",
        "lookalike domain",
        "typosquatting",
        "similar domain"
    ]

    if any(indicator in findings_text or indicator in url
           for indicator in domain_indicators):
        detected_categories.append("Typosquatting and Lookalike Domains")

    return detected_categories


def build_detection_record(scan):
    categories = classify_scan(scan)

    return {
        "scan_id": scan.id,
        "website_url": scan.website_url,
        "risk_score": scan.risk_score,
        "risk_level": scan.risk_level,
        "categories": categories,
        "findings": scan.findings,
        "scanned_at": scan.scanned_at
    }


@router.get("/detections")
def get_attack_detections(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    scans = (
        db.query(Scan)
        .filter(Scan.user_id == current_user.id)
        .order_by(Scan.scanned_at.desc())
        .limit(500)
        .all()
    )

    detections = []

    for scan in scans:
        categories = classify_scan(scan)

        if categories:
            detections.append(
                build_detection_record(scan)
            )

    return {
        "total_detections": len(detections),
        "detections": detections
    }


@router.get("/summary")
def get_attack_summary(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    scans = (
        db.query(Scan)
        .filter(Scan.user_id == current_user.id)
        .order_by(Scan.scanned_at.desc())
        .limit(500)
        .all()
    )

    category_counts = {
        category: 0
        for category in CATEGORY_RULES
    }

    risk_counts = {
        "High": 0,
        "Medium": 0,
        "Low": 0
    }

    detected_scan_ids = set()

    for scan in scans:
        if scan.risk_level in risk_counts:
            risk_counts[scan.risk_level] += 1

        categories = classify_scan(scan)

        if categories:
            detected_scan_ids.add(scan.id)

            for category in categories:
                category_counts[category] += 1

    return {
        "total_scans_analyzed": len(scans),
        "total_detections": len(detected_scan_ids),
        "risk_levels": risk_counts,
        "category_counts": category_counts
    }
