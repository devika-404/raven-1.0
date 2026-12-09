
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, HttpUrl
from sqlalchemy.orm import Session
from urllib.parse import urlparse
import re
from datetime import datetime, timezone

from app.database import get_db
from app.models.scan import Scan
from app.security.auth import get_current_user
import json

router = APIRouter(prefix="/api/scanner", tags=["Website Scanner"])


class ScanRequest(BaseModel):
    website_url: HttpUrl


def analyze_website(url: str):
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    findings = []
    score = 0

    # Check HTTPS
    if parsed.scheme != "https":
        score += 20
        findings.append("Website does not use HTTPS.")

    # Check for IP address instead of domain
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname):
        score += 25
        findings.append("Website uses an IP address instead of a domain name.")

    # Check suspicious URL patterns
    suspicious_words = [
        "login", "verify", "account", "secure",
        "update", "password", "banking", "confirm"
    ]

    if any(word in url.lower() for word in suspicious_words):
        score += 15
        findings.append("URL contains words commonly used in deceptive links.")

    # Check for @ symbol
    if "@" in url:
        score += 25
        findings.append("URL contains an unusual @ symbol.")

    # Check for excessive subdomains
    if len(hostname.split(".")) > 4:
        score += 15
        findings.append("Website contains an unusually long subdomain structure.")

    score = min(score, 100)

    if score >= 60:
        risk_level = "High"
    elif score >= 30:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "findings": findings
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
        status="scanned",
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
        "scanned_at": scan_record.scanned_at
    }
