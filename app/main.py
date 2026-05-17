from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.responses import HTMLResponse

from app.database import init_db
from app.routes import alerts, stats, health
from app.config import get_settings

settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="CyberSentinel",
    description="Defensive IDS/SIEM — log monitoring and alert dashboard",
    version="1.0.0",
    lifespan=lifespan,
)

templates = Jinja2Templates(directory="app/templates")

app.include_router(alerts.router, prefix="/alerts", tags=["Alerts"])
app.include_router(stats.router, prefix="/stats", tags=["Stats"])
app.include_router(health.router, prefix="/health", tags=["Health"])


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    return templates.TemplateResponse("dashboard.html", {"request": request})
