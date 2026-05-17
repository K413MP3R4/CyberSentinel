from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from datetime import datetime, timedelta

from app.database import get_db
from app.models import Alert
from app.schemas import StatsResponse

router = APIRouter()


@router.get("/", response_model=StatsResponse)
def get_stats(db: Session = Depends(get_db)):
    all_alerts = db.query(Alert).all()
    total = len(all_alerts)

    by_level: dict[str, int] = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    by_status: dict[str, int] = {"new": 0, "reviewed": 0, "ignored": 0}

    for a in all_alerts:
        by_level[a.level] = by_level.get(a.level, 0) + 1
        by_status[a.status] = by_status.get(a.status, 0) + 1

    one_hour_ago = datetime.utcnow() - timedelta(hours=1)
    recent = db.query(Alert).filter(Alert.timestamp >= one_hour_ago).count()

    return StatsResponse(
        total=total,
        by_level=by_level,
        by_status=by_status,
        recent_count_last_hour=recent,
    )
