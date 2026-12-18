
import ipaddress
import json
import re
from urllib.parse import urlparse

from fastapi import APIRouter, Depends
from pydantic import BaseModel, HttpUrl, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.scan import Scan
from app.security.auth import get_current_user


router = APIRouter(
    prefix="/api/scanner",
    tags=["Website Scanner"]
)


class ScanRequest(BaseModel):
    website_url: HttpUrl

class BrowserScanRequest(BaseModel):
    website_url: HttpUrl
    hostname: str = Field(min_length=1, max_length=255)
    page_title: str = Field(default="", max_length=500)
    risk_score: int = Field(ge=0, le=100)
    risk_level: str
    findings: list[str] = Field(default_factory=list)
    scanned_at: str


# Known URL-shortening services
SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "ow.ly",
    "buff.ly",
    "cutt.ly",
    "shorturl.at",
    "rb.gy",
    "rebrand.ly"
}

# Words commonly found in phishing-related URL paths.
# Their presence alone does not prove a website is malicious.
SUSPICIOUS_KEYWORDS = {
    "login",
    "verify",
    "account",
    "secure",
    "update",
    "password",
    "banking",
    "confirm",
    "signin",
    "wallet",
    "payment"
}


def analyze_website(url: str):

    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()

    findings = []
    score = 0
    checks = []

    def add_finding(name, points, description):
        nonlocal score

        score += points

        findings.append({
            "check": name,
            "points": points,
            "description": description
        })

    # 1. HTTPS check
    if parsed.scheme != "https":
        add_finding(
            "HTTPS",
            20,
            "Website does not use HTTPS encryption."
        )
    else:
        checks.append("Website uses HTTPS.")

    # 2. IP address check
    try:
        ipaddress.ip_address(hostname)

        add_finding(
            "IP Address",
            25,
            "Website uses an IP address instead of a domain name."
        )

    except ValueError:
        checks.append("No direct IP address detected.")

    # 3. URL credentials check
    if parsed.username is not None or parsed.password is not None:
        add_finding(
            "Embedded Credentials",
            25,
            "URL contains embedded username or password information."
        )
    else:
        checks.append("No embedded credentials detected.")

    # 4. URL shortener check
    if hostname in SHORTENER_DOMAINS:
        add_finding(
            "URL Shortener",
            20,
            "Website uses a known URL-shortening service, hiding the final destination."
        )
    else:
        checks.append("No known URL shortener detected.")

    # 5. Punycode domain check
    if any(label.startswith("xn--") for label in hostname.split(".")):
        add_finding(
            "Punycode Domain",
            20,
            "Domain contains an encoded internationalized label that may require closer inspection."
        )
    else:
        checks.append("No punycode domain detected.")

    # 6. Suspicious keywords in path and query
    path_and_query = (
        parsed.path + " " + parsed.query
    ).lower()

    matched_keywords = sorted({
        word
        for word in SUSPICIOUS_KEYWORDS
        if re.search(rf"(?<![a-z0-9]){re.escape(word)}(?![a-z0-9])", path_and_query)
    })

    if len(matched_keywords) >= 2:
        add_finding(
            "Suspicious Keywords",
            15,
            "URL path or query contains multiple sensitive keywords: "
            + ", ".join(matched_keywords)
        )
    elif len(matched_keywords) == 1:
        add_finding(
            "Suspicious Keyword",
            5,
            "URL contains a potentially sensitive keyword: "
            + matched_keywords[0]
        )
    else:
        checks.append("No suspicious keywords detected in the URL path or query.")

    # 7. Excessive subdomains
    labels = hostname.split(".")

    if len(labels) > 4:
        add_finding(
            "Subdomain Structure",
            15,
            "Domain contains an unusually large number of subdomain labels."
        )
    else:
        checks.append("No excessive subdomain structure detected.")

    # 8. Unusual port
    if parsed.port is not None and parsed.port not in (80, 443):
        add_finding(
            "Unusual Port",
            10,
            f"Website uses a non-standard web port: {parsed.port}."
        )
    else:
        checks.append("No unusual web port detected.")

    # Final score
    score = min(score, 100)

    if score >= 60:
        risk_level = "High"
        recommendation = (
            "Avoid visiting this website or entering sensitive information. "
            "Verify its authenticity through an independent source."
        )

    elif score >= 30:
        risk_level = "Medium"
        recommendation = (
            "Exercise caution. Verify the website address and its legitimacy "
            "before entering personal information."
        )

    else:
        risk_level = "Low"
        recommendation = (
            "No major suspicious URL indicators were detected. "
            "Continue to use normal browsing precautions."
        )

    if not findings:
        findings.append({
            "check": "No Major Indicators",
            "points": 0,
            "description": "No suspicious URL patterns were identified by the current rules."
        })

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "findings": findings,
        "checks_passed": checks,
        "recommendation": recommendation
    }


@router.post("/scan")
def scan_website(
    request: ScanRequest,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):

    website_url = str(request.website_url)

    result = analyze_website(website_url)

    scan_record = Scan(
        user_id=current_user.id,
        website_url=website_url,
        risk_level=result["risk_level"],
        risk_score=result["risk_score"],
        status="completed",
        findings=json.dumps(result["findings"])
    )

    db.add(scan_record)
    db.commit()
    db.refresh(scan_record)

    return {
        "message": "Website scan completed successfully.",
        "scan_id": scan_record.id,
        "website_url": website_url,
        "risk_level": result["risk_level"],
        "risk_score": result["risk_score"],
        "findings": result["findings"],
        "checks_passed": result["checks_passed"],
        "recommendation": result["recommendation"],
        "scanned_at": scan_record.scanned_at
    }


@router.post("/browser-result")
def save_browser_scan(
    request: BrowserScanRequest,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    if request.risk_level not in ("Low", "Medium", "High"):
        from fastapi import HTTPException
        raise HTTPException(
            status_code=422,
            detail="Invalid risk level."
        )

    scan_record = Scan(
        user_id=current_user.id,
        website_url=str(request.website_url),
        risk_level=request.risk_level,
        risk_score=request.risk_score,
        status="completed",
        findings=json.dumps(request.findings)
    )

    db.add(scan_record)
    db.commit()
    db.refresh(scan_record)

    return {
        "success": True,
        "message": "Browser scan saved successfully.",
        "scan_id": scan_record.id,
        "website_url": scan_record.website_url,
        "risk_level": scan_record.risk_level,
        "risk_score": scan_record.risk_score,
        "scanned_at": scan_record.scanned_at
    }


@router.get("/history")
def get_scan_history(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    scans = (
        db.query(Scan)
        .filter(Scan.user_id == current_user.id)
        .order_by(Scan.scanned_at.desc())
        .limit(50)
        .all()
    )

    history = []

    for scan in scans:
        try:
            findings = json.loads(scan.findings) if scan.findings else []
        except (json.JSONDecodeError, TypeError):
            findings = []

        history.append({
            "scan_id": scan.id,
            "website_url": scan.website_url,
            "risk_level": scan.risk_level,
            "risk_score": scan.risk_score,
            "status": scan.status,
            "findings": findings,
            "scanned_at": scan.scanned_at
        })

    return {
        "total_scans": len(history),
        "history": history
    }
