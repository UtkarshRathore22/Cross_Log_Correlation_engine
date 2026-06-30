"""
ONGC Cybersecurity Platform - FastAPI Application
===================================================
Main application entry point. Sets up:
  - CORS middleware
  - RASP middleware
  - API routers
  - Database initialization
  - Redis cache connection
  - Background log simulation
"""

import sys
import os

# Add project root to path for module imports
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, PROJECT_ROOT)

from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import logging

try:
    import structlog
    logger = structlog.get_logger(__name__)
except ImportError:
    logger = logging.getLogger(__name__)

from .core.config import settings
from .core.database import init_db, close_db
from .core.redis_cache import cache
from .middleware.rasp import RASPMiddleware
from .api.routes import router as api_router

# ── In-memory stores (used when DB/Redis unavailable) ────────────
rasp_alerts_store = []
events_store = []
incidents_store = []


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifecycle manager."""
    logger.info("Starting ONGC Cybersecurity Platform", version=settings.APP_VERSION)

    # Initialize database
    try:
        await init_db()
        logger.info("Database initialized")
    except Exception as e:
        logger.warning("Database unavailable, using in-memory stores", error=str(e))

    # Connect Redis
    try:
        await cache.connect()
        logger.info("Redis cache connected")
    except Exception as e:
        logger.warning("Redis unavailable, caching disabled", error=str(e))

    # Train AI models
    try:
        from ai_engine.predictor import threat_predictor
        if not threat_predictor.load_model():
            threat_predictor.train()
            threat_predictor.save_model()
        logger.info("AI models ready")
    except Exception as e:
        logger.warning("AI model initialization deferred", error=str(e))

    # Generate initial demo data
    try:
        from .services.data_service import initialize_demo_data
        await initialize_demo_data()
        logger.info("Demo data generated")
    except Exception as e:
        logger.warning("Demo data generation deferred", error=str(e))

    yield

    # Shutdown
    await close_db()
    await cache.disconnect()
    logger.info("ONGC Cybersecurity Platform shutdown complete")


# ── Create FastAPI application ───────────────────────────────────
app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="AI-Powered Cross-Log Correlation and Attack Path Reconstruction Engine for ONGC",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# ── CORS Middleware ──────────────────────────────────────────────
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Allow all origins for development
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── RASP Middleware ──────────────────────────────────────────────
app.add_middleware(RASPMiddleware, rasp_store=rasp_alerts_store)

# ── Include API routes ───────────────────────────────────────────
app.include_router(api_router, prefix="/api/v1")


# ── Health check ─────────────────────────────────────────────────
@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "service": settings.APP_NAME,
        "version": settings.APP_VERSION,
    }


@app.get("/")
async def root():
    return {
        "message": "ONGC AI-Powered Cross-Log Correlation Engine",
        "version": settings.APP_VERSION,
        "docs": "/docs",
    }
