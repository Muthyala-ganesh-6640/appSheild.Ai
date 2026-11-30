from typing import List, Optional

from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException, Query, status
import httpx
from pymongo import DESCENDING
from pymongo.asynchronous.database import AsyncDatabase

from app.ai.advisor import answer_security_question, generate_executive_ai_summary
from app.api.deps import get_current_user
from app.core.config import get_settings
from app.database.mongodb import (
    COLLECTION_AI_CONVERSATIONS,
    COLLECTION_FINDINGS,
    COLLECTION_REPORTS,
    COLLECTION_SCANS,
    COLLECTION_WEBSITES,
    get_col,
    get_database,
)
from app.database.objectid import parse_object_id, serialize_doc
from app.models.documents import AIConversationDocument, ReportDocument
from app.reports.generator import write_report_files
from app.schemas.dashboard import AIAskRequest, AIConversationResponse, AIGenerateReportRequest

router = APIRouter(prefix="/ai", tags=["AI Security Advisor"])


async def _resolve_scan_context(
    db: AsyncDatabase,
    user_id: ObjectId,
    website_id: Optional[str],
    scan_id: Optional[str],
    is_demo: bool = False,
):
    website: Optional[dict] = None
    scan: Optional[dict] = None
    previous_scan: Optional[dict] = None

    scans_col = get_col(db, COLLECTION_SCANS, is_demo)
    sites_col = get_col(db, COLLECTION_WEBSITES, is_demo)
    findings_col = get_col(db, COLLECTION_FINDINGS, is_demo)

    if scan_id is not None:
        scan_oid = parse_object_id(scan_id, "Scan")
        scan = await scans_col.find_one({"_id": scan_oid, "user_id": user_id})
        if not scan:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
        website = await sites_col.find_one({"_id": scan["website_id"], "user_id": user_id})
    elif website_id is not None:
        site_oid = parse_object_id(website_id, "Website")
        website = await sites_col.find_one({"_id": site_oid, "user_id": user_id})
        if not website:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Website not found.")
        scan = await scans_col.find_one(
            {"website_id": site_oid, "user_id": user_id, "status": "completed"},
            sort=[("completed_at", DESCENDING), ("_id", DESCENDING)],
        )

    findings: List[dict] = []
    if scan:
        findings = await findings_col.find({"scan_id": scan["_id"]}).to_list(length=500)
        if website:
            previous_scan = await scans_col.find_one(
                {
                    "website_id": website["_id"],
                    "user_id": user_id,
                    "status": "completed",
                    "_id": {"$ne": scan["_id"]},
                },
                sort=[("completed_at", DESCENDING), ("_id", DESCENDING)],
            )
    return website, scan, findings, previous_scan


@router.get("/status")
async def ai_provider_status(current_user: dict = Depends(get_current_user)):
    settings = get_settings()
    reachable = False
    detail = "Configured"
    if not settings.AI_ENABLED:
        detail = "AI disabled via configuration."
    elif settings.AI_PROVIDER.lower() == "ollama":
        try:
            async with httpx.AsyncClient(timeout=2.5) as client:
                r = await client.get(f"{settings.OLLAMA_BASE_URL.rstrip('/')}/api/tags")
                reachable = r.status_code == 200
                detail = "Ollama reachable" if reachable else f"Ollama returned HTTP {r.status_code}"
        except Exception:
            detail = (
                "Ollama unreachable — using transparent predefined demo responses"
                if current_user.get("is_demo")
                else "Ollama unreachable — using evidence-based fallback"
            )
    elif settings.AI_PROVIDER.lower() == "cloud":
        reachable = bool(settings.CLOUD_AI_BASE_URL and settings.CLOUD_AI_API_KEY and settings.CLOUD_AI_MODEL)
        detail = "Cloud AI configured" if reachable else "Cloud AI credentials incomplete"

    return {
        "ai_enabled": settings.AI_ENABLED,
        "provider": settings.AI_PROVIDER,
        "model": settings.OLLAMA_MODEL if settings.AI_PROVIDER.lower() == "ollama" else settings.CLOUD_AI_MODEL,
        "endpoint": settings.OLLAMA_BASE_URL if settings.AI_PROVIDER.lower() == "ollama" else settings.CLOUD_AI_BASE_URL,
        "reachable": reachable,
        "detail": detail,
        "is_demo": bool(current_user.get("is_demo")),
    }


@router.get("/history", response_model=List[AIConversationResponse])
async def list_ai_history(
    website_id: Optional[str] = Query(default=None),
    limit: int = Query(default=30, ge=1, le=100),
    current_user: dict = Depends(get_current_user),
    db: AsyncDatabase = Depends(get_database),
):
    is_demo = bool(current_user.get("is_demo"))
    filt: dict = {"user_id": current_user["_id"]}
    if website_id is not None:
        filt["website_id"] = parse_object_id(website_id, "Website")
    rows = await get_col(db, COLLECTION_AI_CONVERSATIONS, is_demo).find(filt).sort("created_at", DESCENDING).limit(limit).to_list(length=limit)
    return [AIConversationResponse(**serialize_doc(r)) for r in rows]


@router.post("/ask", response_model=AIConversationResponse)
async def ask_ai_advisor(
    payload: AIAskRequest,
    current_user: dict = Depends(get_current_user),
    db: AsyncDatabase = Depends(get_database),
):
    is_demo = bool(current_user.get("is_demo"))
    website, scan, findings, previous_scan = await _resolve_scan_context(
        db, current_user["_id"], payload.website_id, payload.scan_id, is_demo=is_demo
    )
    answer, provider_used = await answer_security_question(
        question=payload.question,
        website=website,
        scan=scan,
        findings=findings,
        previous_scan=previous_scan,
        is_demo=is_demo,
    )
    convo = AIConversationDocument(
        user_id=current_user["_id"],
        website_id=website["_id"] if website else None,
        scan_id=scan["_id"] if scan else None,
        question=payload.question,
        answer=answer,
        provider_used=provider_used,
    ).model_dump(by_alias=True)
    convo["is_demo"] = is_demo
    convo["environment"] = "demo" if is_demo else "production"
    await get_col(db, COLLECTION_AI_CONVERSATIONS, is_demo).insert_one(convo)
    return AIConversationResponse(**serialize_doc(convo))


@router.post("/generate-report")
async def generate_ai_report_summary(
    payload: AIGenerateReportRequest,
    current_user: dict = Depends(get_current_user),
    db: AsyncDatabase = Depends(get_database),
):
    is_demo = bool(current_user.get("is_demo"))
    website, scan, findings, previous_scan = await _resolve_scan_context(
        db, current_user["_id"], None, payload.scan_id, is_demo=is_demo
    )
    if not scan or not website:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    if scan.get("status") != "completed":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Scan must be completed before generating an AI report summary.")

    summary_text, provider_used = await generate_executive_ai_summary(
        website=website,
        scan=scan,
        findings=findings,
        previous_scan=previous_scan,
        is_demo=is_demo,
    )

    comparison = (scan.get("summary_data") or {}).get("comparison") if scan.get("summary_data") else None
    paths = write_report_files(website, scan, findings, ai_summary=summary_text, comparison=comparison, is_demo=is_demo)

    reports_col = get_col(db, COLLECTION_REPORTS, is_demo)
    report = await reports_col.find_one({"scan_id": scan["_id"], "user_id": current_user["_id"]})
    if report:
        await reports_col.update_one(
            {"_id": report["_id"]},
            {
                "$set": {
                    "ai_summary": summary_text,
                    "report_path": paths["pdf_path"],
                    "json_path": paths["json_path"],
                }
            },
        )
        report_id = str(report["_id"])
    else:
        report_doc = ReportDocument(
            scan_id=scan["_id"],
            website_id=website["_id"],
            user_id=current_user["_id"],
            report_path=paths["pdf_path"],
            json_path=paths["json_path"],
            report_format="pdf",
            ai_summary=summary_text,
        ).model_dump(by_alias=True)
        report_doc["is_demo"] = is_demo
        report_doc["environment"] = "demo" if is_demo else "production"
        await reports_col.insert_one(report_doc)
        report_id = str(report_doc["_id"])

    return {
        "report_id": report_id,
        "scan_id": str(scan["_id"]),
        "provider_used": provider_used,
        "ai_summary": summary_text,
    }
