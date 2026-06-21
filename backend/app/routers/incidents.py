"""Incident API endpoints."""
from fastapi import APIRouter, Query
from typing import Optional
from app.services.identity_service import get_identity_service

router = APIRouter(prefix="/api/incidents", tags=["incidents"])

@router.get("")
async def list_incidents(
    severity: Optional[str] = None,
    incident_type: Optional[str] = None,
):
    service = get_identity_service()
    return service.get_all_incidents(severity, incident_type)

@router.get("/summary")
async def get_incident_summary():
    service = get_identity_service()
    return service.get_incident_summary()

@router.get("/{incident_id}")
async def get_incident(incident_id: str):
    service = get_identity_service()
    result = service.get_incident(incident_id)
    if not result:
        return {"error": "Incident not found"}
    return result
