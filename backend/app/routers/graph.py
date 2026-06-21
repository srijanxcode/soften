"""Graph API endpoints."""
from fastapi import APIRouter, Query
from app.services.identity_service import get_identity_service

router = APIRouter(prefix="/api/graph", tags=["graph"])

@router.get("/full")
async def get_full_graph():
    service = get_identity_service()
    return service.get_full_graph()

@router.get("/{identity_id}")
async def get_identity_graph(identity_id: str, depth: int = Query(3, ge=1, le=5)):
    service = get_identity_service()
    return service.get_identity_graph(identity_id, depth)

@router.get("/{identity_id}/hidden-paths")
async def get_hidden_paths(identity_id: str):
    service = get_identity_service()
    return service.get_hidden_paths(identity_id)
