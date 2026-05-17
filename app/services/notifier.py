"""
Optional Discord webhook notifier.
Only sends if DISCORD_WEBHOOK_URL is configured.
"""
import httpx
from datetime import datetime
from app.config import get_settings

settings = get_settings()

LEVEL_COLORS = {
    "low": 0x3498DB,       # blue
    "medium": 0xF39C12,    # orange
    "high": 0xE74C3C,      # red
    "critical": 0x8B0000,  # dark red
}


async def notify_discord(alert_data: dict) -> bool:
    url = settings.discord_webhook_url
    if not url:
        return False

    level = alert_data.get("level", "low")
    color = LEVEL_COLORS.get(level, 0x95A5A6)

    embed = {
        "title": f"[{level.upper()}] {alert_data.get('title', 'Alert')}",
        "description": alert_data.get("description", ""),
        "color": color,
        "fields": [
            {"name": "Type", "value": alert_data.get("event_type", "-"), "inline": True},
            {"name": "Source IP", "value": alert_data.get("source_ip") or "N/A", "inline": True},
            {"name": "Time", "value": str(alert_data.get("timestamp", datetime.utcnow())), "inline": False},
        ],
        "footer": {"text": "CyberSentinel IDS"},
    }

    payload = {"embeds": [embed]}

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(url, json=payload)
            return resp.status_code in (200, 204)
    except Exception:
        return False
