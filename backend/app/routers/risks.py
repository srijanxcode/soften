"""Risk API endpoints."""
from fastapi import APIRouter, Query
from app.services.identity_service import get_identity_service

router = APIRouter(prefix="/api/risks", tags=["risks"])

@router.get("/rankings")
async def get_risk_rankings(limit: int = Query(50, ge=1, le=200)):
    service = get_identity_service()
    return service.get_risk_rankings(limit)

@router.get("/{identity_id}")
async def get_risk_profile(identity_id: str):
    service = get_identity_service()
    result = service.get_risk_profile(identity_id)
    if not result:
        return {"error": "Risk profile not found"}
    return result
