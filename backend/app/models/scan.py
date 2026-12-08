
from datetime import datetime

from sqlalchemy import DateTime, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True, autoincrement=True
    )
    user_id: Mapped[int | None] = mapped_column(
        Integer, nullable=True, index=True
    )
    website_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    risk_level: Mapped[str] = mapped_column(
        String(20), default="pending", nullable=False
    )
    risk_score: Mapped[int] = mapped_column(
        Integer, default=0, nullable=False
    )
    status: Mapped[str] = mapped_column(
        String(30), default="completed", nullable=False
    )
    findings: Mapped[str | None] = mapped_column(Text, nullable=True)
    scanned_at: Mapped[datetime] = mapped_column(
        DateTime, server_default=func.now(), nullable=False
    )
