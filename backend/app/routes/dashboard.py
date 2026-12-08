
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.database import get_db
from app.models.scan import Scan
from app.models.user import User
from app.security.auth import get_current_user

router = APIRouter(
    prefix="/api/dashboard",
    tags=["Dashboard"]
)


@router.get("/stats")
def get_dashboard_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    total_scans = db.query(func.count(Scan.id)).filter(
        Scan.user_id == current_user.id
    ).scalar() or 0

    threats_detected = db.query(func.count(Scan.id)).filter(
        Scan.user_id == current_user.id,
        Scan.risk_level.in_(["medium", "high", "critical"])
    ).scalar() or 0

    high_risk_scans = db.query(func.count(Scan.id)).filter(
        Scan.user_id == current_user.id,
        Scan.risk_level.in_(["high", "critical"])
    ).scalar() or 0

    blocked_websites = db.query(func.count(Scan.id)).filter(
        Scan.user_id == current_user.id,
        Scan.status == "blocked"
    ).scalar() or 0

    recent_scans = db.query(Scan).filter(
        Scan.user_id == current_user.id
    ).order_by(
        Scan.scanned_at.desc()
    ).limit(5).all()

    return {
        "total_scans": total_scans,
        "threats_detected": threats_detected,
        "high_risk_scans": high_risk_scans,
        "blocked_websites": blocked_websites,
        "recent_scans": [
            {
                "id": scan.id,
                "website_url": scan.website_url,
                "risk_level": scan.risk_level,
                "risk_score": scan.risk_score,
                "status": scan.status,
                "scanned_at": scan.scanned_at
            }
            for scan in recent_scans
        ]
    }
