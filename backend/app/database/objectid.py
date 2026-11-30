from typing import Any, Dict, List

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import HTTPException, status


def parse_object_id(raw_id: Any, resource_name: str = "Resource") -> ObjectId:
    """Validate and convert a string or ObjectId into a BSON ObjectId."""
    if isinstance(raw_id, ObjectId):
        return raw_id
    if not isinstance(raw_id, str) or not ObjectId.is_valid(raw_id.strip()):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid {resource_name} ID format.",
        )
    try:
        return ObjectId(raw_id.strip())
    except InvalidId as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid {resource_name} ID format.",
        ) from exc


def serialize_doc(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Convert MongoDB document `_id` and ObjectId reference fields to JSON-safe strings."""
    out: Dict[str, Any] = {}
    for k, v in doc.items():
        if k == "_id":
            out["id"] = str(v)
        elif isinstance(v, ObjectId):
            out[k] = str(v)
        elif isinstance(v, list):
            out[k] = [str(item) if isinstance(item, ObjectId) else item for item in v]
        else:
            out[k] = v
    return out


def serialize_docs(docs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [serialize_doc(d) for d in docs]
