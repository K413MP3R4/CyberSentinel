from datetime import datetime
from typing import Optional
from pydantic import BaseModel


class AlertBase(BaseModel):
    title: str
    description: str
    level: str
    event_type: str
    source_ip: Optional[str] = None
    raw_line: Optional[str] = None


class AlertCreate(AlertBase):
    timestamp: datetime


class AlertRead(AlertBase):
    id: int
    timestamp: datetime
    status: str

    model_config = {"from_attributes": True}


class AlertStatusUpdate(BaseModel):
    status: str


class StatsResponse(BaseModel):
    total: int
    by_level: dict[str, int]
    by_status: dict[str, int]
    recent_count_last_hour: int
