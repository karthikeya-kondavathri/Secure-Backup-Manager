"""Independent FastAPI Application for Program 2: Emergency Decryption & Recovery Manager."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.app.api.auth_routes import build_auth_router
from backend.app.api.recovery_routes import router as recovery_router
from backend.app.core.config import get_settings
from backend.app.core.logging import configure_logging
from backend.app.database.session import check_database_health

settings = get_settings()
configure_logging("program_2_recovery")

app = FastAPI(
    title="SBEM Program 2 — Emergency Decryption & Recovery Manager",
    version=settings.APP_VERSION,
    description="Explicit, human-authorized emergency decryption & recovery without modifying encrypted DB records.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.parse_cors(settings.RECOVERY_CORS_ORIGINS),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(build_auth_router("PROGRAM_2"))
app.include_router(recovery_router)


@app.get("/health")
def health() -> dict:
    db_ok, db_msg = check_database_health()
    return {
        "program": "PROGRAM_2_RECOVERY",
        "status": "ok" if db_ok else "degraded",
        "database": db_msg,
        "auto_decryption": False,
    }
