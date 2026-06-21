"""Identity API endpoints."""
from fastapi import APIRouter, Query
from typing import Optional
from app.services.identity_service import get_identity_service

router = APIRouter(prefix="/api/identities", tags=["identities"])

@router.get("")
async def list_identities(
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=100),
    risk_level: Optional[str] = None,
    platform: Optional[str] = None,
    search: Optional[str] = None,
):
    service = get_identity_service()
    return service.get_all_identities(page, per_page, risk_level, platform, search)

@router.get("/{identity_id}")
async def get_identity(identity_id: str):
    service = get_identity_service()
    result = service.get_identity(identity_id)
    if not result:
        return {"error": "Identity not found"}
    return result
