from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from sqlalchemy.orm import Session
from typing import Optional

from app.database import get_db
from app.models import Alert
from app.schemas import AlertRead, AlertStatusUpdate
from app.services.notifier import notify_discord
from app.config import get_settings
from app.services.file_monitor import run_analysis

router = APIRouter()
settings = get_settings()


@router.get("/", response_model=list[AlertRead])
def get_alerts(
    level: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = 100,
    db: Session = Depends(get_db),
):
    q = db.query(Alert).order_by(Alert.timestamp.desc())
    if level:
        q = q.filter(Alert.level == level)
    if status:
        q = q.filter(Alert.status == status)
    return q.limit(limit).all()


@router.get("/{alert_id}", response_model=AlertRead)
def get_alert(alert_id: int, db: Session = Depends(get_db)):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@router.post("/{alert_id}/review", response_model=AlertRead)
def review_alert(alert_id: int, db: Session = Depends(get_db)):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = "reviewed"
    db.commit()
    db.refresh(alert)
    return alert


@router.post("/{alert_id}/ignore", response_model=AlertRead)
def ignore_alert(alert_id: int, db: Session = Depends(get_db)):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = "ignored"
    db.commit()
    db.refresh(alert)
    return alert


@router.post("/analyze", summary="Run log analysis and generate alerts")
def analyze(background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    created = run_analysis(settings.log_file_path, db)
    return {"analyzed": True, "alerts_created": len(created)}
