from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
import jwt
from pymongo.asynchronous.database import AsyncDatabase
from pymongo.errors import DuplicateKeyError, PyMongoError

from app.api.deps import get_current_user, require_production_user
from app.core.config import get_settings
from app.core.rate_limit import auth_rate_limiter
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    validate_password_strength,
    verify_password,
)
from app.database.mongodb import COLLECTION_USERS, get_col, get_database
from app.database.objectid import parse_object_id, serialize_doc
from app.models.documents import UserDocument, default_notification_prefs
from app.schemas.auth import (
    LoginRequest,
    PasswordChangeRequest,
    RefreshRequest,
    RegisterRequest,
    TokenResponse,
    UserProfileUpdate,
    UserResponse,
)
from app.services.demo_service import seed_demo_environment

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _to_user_response(user_doc: dict, is_demo: bool = False) -> UserResponse:
    serialized = serialize_doc(user_doc)
    serialized.setdefault("notification_preferences", default_notification_prefs())
    serialized.setdefault("is_active", True)
    serialized["is_demo"] = bool(is_demo or serialized.get("is_demo", False))
    serialized["environment"] = "demo" if serialized["is_demo"] else "production"
    return UserResponse(**serialized)


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
async def register(
    payload: RegisterRequest,
    request: Request,
    db: AsyncDatabase = Depends(get_database),
):
    client_ip = request.client.host if request.client else "unknown"
    allowed, retry_after = auth_rate_limiter.check_and_record(f"reg:{client_ip}", max_requests=20, window_seconds=300)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many registration attempts. Retry in {retry_after} seconds.",
        )

    pwd_error = validate_password_strength(payload.password)
    if pwd_error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=pwd_error)

    normalized_email = payload.email.strip().lower()
    settings = get_settings()
    if normalized_email == settings.DEMO_USER_EMAIL.strip().lower():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This email is reserved for the isolated Demo Mode account.",
        )

    user_doc = UserDocument(
        name=payload.name.strip(),
        email=normalized_email,
        password_hash=hash_password(payload.password),
        notification_preferences=default_notification_prefs(),
    ).model_dump(by_alias=True)
    user_doc["is_demo"] = False
    user_doc["environment"] = "production"

    try:
        existing = await db[COLLECTION_USERS].find_one({"email": normalized_email})
        if existing:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An account with this email already exists.",
            )
        await db[COLLECTION_USERS].insert_one(user_doc)
    except DuplicateKeyError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )
    except PyMongoError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service is temporarily unavailable.",
        )

    uid = str(user_doc["_id"])
    return TokenResponse(
        access_token=create_access_token(uid, {"email": user_doc["email"], "is_demo": False, "env": "production"}),
        refresh_token=create_refresh_token(uid, {"is_demo": False, "env": "production"}),
        user=_to_user_response(user_doc, is_demo=False),
    )


@router.post("/login", response_model=TokenResponse)
async def login(
    payload: LoginRequest,
    request: Request,
    db: AsyncDatabase = Depends(get_database),
):
    client_ip = request.client.host if request.client else "unknown"
    allowed, retry_after = auth_rate_limiter.check_and_record(f"login:{client_ip}", max_requests=30, window_seconds=300)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many login attempts. Retry in {retry_after} seconds.",
        )

    normalized_email = payload.email.strip().lower()
    settings = get_settings()
    is_demo_email = settings.DEMO_ENABLED and normalized_email == settings.DEMO_USER_EMAIL.strip().lower()

    try:
        if is_demo_email:
            await seed_demo_environment(db, reset=False)
            user = await get_col(db, COLLECTION_USERS, is_demo=True).find_one({"email": normalized_email})
        else:
            user = await db[COLLECTION_USERS].find_one({"email": normalized_email})
    except PyMongoError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service is temporarily unavailable.",
        )

    if not user or not user.get("is_active", True) or not verify_password(payload.password, user["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    uid = str(user["_id"])
    extra = {"email": user["email"], "is_demo": is_demo_email, "env": "demo" if is_demo_email else "production"}
    return TokenResponse(
        access_token=create_access_token(uid, extra),
        refresh_token=create_refresh_token(uid, {"is_demo": is_demo_email, "env": extra["env"]}),
        user=_to_user_response(user, is_demo=is_demo_email),
    )


@router.post("/demo", response_model=TokenResponse)
async def explore_demo(
    request: Request,
    db: AsyncDatabase = Depends(get_database),
):
    """Open an isolated read-only Demo Mode session backed by `demo_*` MongoDB collections."""
    settings = get_settings()
    if not settings.DEMO_ENABLED:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Demo Mode is disabled.")

    client_ip = request.client.host if request.client else "unknown"
    allowed, retry_after = auth_rate_limiter.check_and_record(f"demo:{client_ip}", max_requests=40, window_seconds=300)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many demo session requests. Retry in {retry_after} seconds.",
        )

    try:
        demo_user = await seed_demo_environment(db, reset=False)
    except PyMongoError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service is temporarily unavailable.",
        )

    uid = str(demo_user["_id"])
    return TokenResponse(
        access_token=create_access_token(uid, {"email": demo_user["email"], "is_demo": True, "env": "demo"}),
        refresh_token=create_refresh_token(uid, {"is_demo": True, "env": "demo"}),
        user=_to_user_response(demo_user, is_demo=True),
    )


@router.post("/refresh", response_model=TokenResponse)
async def refresh_tokens(
    payload: RefreshRequest,
    db: AsyncDatabase = Depends(get_database),
):
    try:
        decoded = decode_token(payload.refresh_token, expected_type="refresh")
        user_oid = parse_object_id(decoded["sub"], "User")
        is_demo = bool(decoded.get("is_demo", False))
    except (jwt.PyJWTError, KeyError, ValueError, HTTPException):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token.",
        )

    try:
        user = await get_col(db, COLLECTION_USERS, is_demo=is_demo).find_one({"_id": user_oid})
    except PyMongoError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service is temporarily unavailable.",
        )

    if not user or not user.get("is_active", True):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found.")

    uid = str(user["_id"])
    env = "demo" if is_demo else "production"
    return TokenResponse(
        access_token=create_access_token(uid, {"email": user["email"], "is_demo": is_demo, "env": env}),
        refresh_token=create_refresh_token(uid, {"is_demo": is_demo, "env": env}),
        user=_to_user_response(user, is_demo=is_demo),
    )


@router.post("/logout")
async def logout(current_user: dict = Depends(get_current_user)):
    return {"message": "Logged out successfully.", "user_id": str(current_user["_id"])}


@router.get("/me", response_model=UserResponse)
async def get_me(current_user: dict = Depends(get_current_user)):
    return _to_user_response(current_user, is_demo=bool(current_user.get("is_demo")))


@router.patch("/me", response_model=UserResponse)
async def update_profile(
    payload: UserProfileUpdate,
    current_user: dict = Depends(require_production_user),
    db: AsyncDatabase = Depends(get_database),
):
    updates: dict = {"updated_at": datetime.now(timezone.utc)}
    if payload.name is not None:
        updates["name"] = payload.name.strip()
    if payload.notification_preferences is not None:
        merged = dict(current_user.get("notification_preferences") or default_notification_prefs())
        merged.update(payload.notification_preferences)
        updates["notification_preferences"] = merged

    await db[COLLECTION_USERS].update_one({"_id": current_user["_id"]}, {"$set": updates})
    updated = await db[COLLECTION_USERS].find_one({"_id": current_user["_id"]})
    return _to_user_response(updated, is_demo=False)


@router.post("/change-password")
async def change_password(
    payload: PasswordChangeRequest,
    current_user: dict = Depends(require_production_user),
    db: AsyncDatabase = Depends(get_database),
):
    if not verify_password(payload.current_password, current_user["password_hash"]):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect.")

    pwd_error = validate_password_strength(payload.new_password)
    if pwd_error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=pwd_error)

    await db[COLLECTION_USERS].update_one(
        {"_id": current_user["_id"]},
        {
            "$set": {
                "password_hash": hash_password(payload.new_password),
                "updated_at": datetime.now(timezone.utc),
            }
        },
    )
    return {"message": "Password updated successfully."}
