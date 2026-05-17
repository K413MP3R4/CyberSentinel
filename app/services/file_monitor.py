"""
Log analysis entry point — parse a log file and persist new alerts to DB.
"""
from sqlalchemy.orm import Session

from app.services.log_parser import parse_file
from app.services.detector import detect
from app.models import Alert


def run_analysis(log_path: str, db: Session) -> list[Alert]:
    events = parse_file(log_path)
    alert_schemas = detect(events)

    created: list[Alert] = []
    for schema in alert_schemas:
        alert = Alert(
            title=schema.title,
            description=schema.description,
            level=schema.level,
            event_type=schema.event_type,
            source_ip=schema.source_ip,
            timestamp=schema.timestamp,
            raw_line=schema.raw_line,
            status="new",
        )
        db.add(alert)
        db.commit()
        db.refresh(alert)
        created.append(alert)

    return created
