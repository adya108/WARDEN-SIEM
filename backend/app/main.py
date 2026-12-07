"""WARDEN SIEM - FastAPI Application Entry Point."""

from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.config import get_settings
from app.database import Base, SessionLocal, engine, ensure_schema_columns
from app.routers import (
    alerts_router,
    analytics_router,
    auth_router,
    dashboard_router,
    detection_rules_router,
    endpoints_router,
    events_router,
    hunting_router,
    incidents_router,
    mitre_router,
    playbook_router,
    reports_router,
    rules_router,
    settings_router,
    simulation_router,
    splunk_router,
    threat_intel_router,
    websocket_router,
)
from app.seed import seed_database

settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    ensure_schema_columns(engine)
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()
    yield


app = FastAPI(
    title=settings.APP_NAME,
    description="WARDEN – Windows Activity & Real-time Detection Engine (SOC Platform)",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error", "type": exc.__class__.__name__},
    )


@app.get("/api/health", tags=["Health"])
def health_check():
    return {
        "status": "operational",
        "service": settings.APP_NAME,
        "mode": "splunk_live" if settings.splunk_configured else "simulated_demo",
    }


app.include_router(auth_router.router)
app.include_router(dashboard_router.router)
app.include_router(events_router.router)
app.include_router(rules_router.router)
app.include_router(detection_rules_router.router)
app.include_router(alerts_router.router)
app.include_router(incidents_router.router)
app.include_router(threat_intel_router.router)
app.include_router(reports_router.router)
app.include_router(splunk_router.router)
app.include_router(settings_router.router)
app.include_router(mitre_router.router)
app.include_router(hunting_router.router)
app.include_router(endpoints_router.router)
app.include_router(analytics_router.router)
app.include_router(simulation_router.router)
app.include_router(playbook_router.router)
app.include_router(websocket_router.router)
