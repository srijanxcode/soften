"""
Identity Sprawl & Privileged Access Abuse Detection Platform
Main FastAPI application entry point.
"""
import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.config import settings
from app.routers import dashboard, identities, risks, graph, incidents

app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Enterprise Identity Risk Intelligence Platform — "
                "Detects identity sprawl, privilege abuse, and behavioral anomalies "
                "across Active Directory, AWS IAM, Okta, Salesforce, and ServiceNow.",
)

# CORS — reads from env var for deployed environments (Vercel, Render, Docker).
# Set CORS_ORIGINS="https://your-app.vercel.app,https://custom.domain" on Render.
_raw_origins = os.environ.get(
    "CORS_ORIGINS",
    "http://localhost:3000,http://127.0.0.1:3000"
)
allowed_origins = [o.strip() for o in _raw_origins.split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register routers
app.include_router(dashboard.router)
app.include_router(identities.router)
app.include_router(risks.router)
app.include_router(graph.router)
app.include_router(incidents.router)


@app.get("/")
async def root():
    return {
        "name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "status": "operational",
        "endpoints": {
            "dashboard": "/api/dashboard/summary",
            "identities": "/api/identities",
            "risks": "/api/risks/rankings",
            "graph": "/api/graph/full",
            "incidents": "/api/incidents",
            "docs": "/docs",
        }
    }


@app.get("/health")
async def health():
    return {"status": "healthy"}
