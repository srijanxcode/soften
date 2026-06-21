"""Dashboard API endpoints."""
from fastapi import APIRouter
from app.services.identity_service import get_identity_service

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])

@router.get("/summary")
async def get_dashboard_summary():
    service = get_identity_service()
    return service.get_dashboard_summary()

@router.get("/correlation")
async def get_correlation_summary():
    service = get_identity_service()
    return service.get_correlation_summary()
