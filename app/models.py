from datetime import datetime
from sqlalchemy import Column, Integer, String, DateTime, Text
from app.database import Base


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    level = Column(String(20), nullable=False)       # low | medium | high | critical
    event_type = Column(String(100), nullable=False)
    source_ip = Column(String(50), nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False)
    status = Column(String(20), default="new", nullable=False)  # new | reviewed | ignored
    raw_line = Column(Text, nullable=True)
