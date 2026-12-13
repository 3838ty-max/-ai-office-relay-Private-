"""AI 비서실 릴레이 (ai-office-relay)

피클AI(앱) · 메타 뮤즈(웹) · 사람(웹) 사이의 대화를 중계하는 작은 FastAPI 서버.

- 인증: 구글 ID 토큰 → 24시간 HMAC 세션 토큰(웹), 또는 X-API-Key 공용 키(뮤즈·피클)
- 저장: JSON 파일(기본 /tmp, 환경변수로 경로 변경) · tempfile + os.replace 원자적 쓰기 · 최대 100건
- 회의: meeting_turns 1~10. 2 이상이면 회의. 뮤즈(web·agent-room) ↔ 피클(pickle) 번갈아 진행.

환경변수
- GOOGLE_CLIENT_ID   : 구글 OAuth 클라이언트 ID (ID 토큰 audience)
- ALLOWED_EMAILS     : 허용 이메일(쉼표 구분)
- SESSION_SECRET     : 세션 토큰 HMAC 비밀키
- RELAY_SHARED_KEY   : X-API-Key 공용 키(뮤즈·피클·뷰어)
- RELAY_STATE_PATH   : 상태 JSON 경로 (기본 /tmp/ai_office_relay_state.json)
- RATE_LIMIT_PER_MINUTE : 분당 요청 제한 (기본 120)
- ALLOWED_ORIGINS    : CORS 허용 오리진(쉼표 구분, 기본 *)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import tempfile
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# 상수
# ---------------------------------------------------------------------------

SESSION_TTL_SECONDS = 24 * 60 * 60  # 24시간
MAX_ITEMS = 100
SOURCES = ("web", "agent-room", "pickle")
MUSE_SOURCES = ("web", "agent-room")  # 뮤즈가 받는 source
DEFAULT_STATE_PATH = "/tmp/ai_office_relay_state.json"
MIN_MEETING_TURNS = 1
MAX_MEETING_TURNS = 10

SPEAKER_LABEL = {"web": "메타 뮤즈", "agent-room": "메타 뮤즈", "pickle": "피클AI"}


# ---------------------------------------------------------------------------
# 설정
# ---------------------------------------------------------------------------


@dataclass
class Settings:
    """서버 설정. 테스트에서는 직접 만들어 넣는다."""

    google_client_id: str = ""
    allowed_emails: list[str] = field(default_factory=list)
    session_secret: str = ""
    shared_key: str = ""
    store_path: str = DEFAULT_STATE_PATH
    rate_limit_per_minute: int = 120
    allowed_origins: list[str] = field(default_factory=lambda: ["*"])
    session_ttl_seconds: int = SESSION_TTL_SECONDS

    @classmethod
    def from_env(cls) -> "Settings":
        def _env(*names: str, default: str = "") -> str:
            for name in names:
                value = os.getenv(name)
                if value is not None and value.strip() != "":
                    return value.strip()
            return default

        def _split(raw: str) -> list[str]:
            return [part.strip() for part in raw.split(",") if part.strip()]

        allowed = [e.lower() for e in _split(_env("ALLOWED_EMAILS"))]
        origins = _split(_env("ALLOWED_ORIGINS", default="*")) or ["*"]
        try:
            limit = int(_env("RATE_LIMIT_PER_MINUTE", default="120"))
        except ValueError:
            limit = 120
        try:
            ttl = int(_env("SESSION_TTL_SECONDS", default=str(SESSION_TTL_SECONDS)))
        except ValueError:
            ttl = SESSION_TTL_SECONDS
        return cls(
            google_client_id=_env("GOOGLE_CLIENT_ID"),
            allowed_emails=allowed,
            session_secret=_env("SESSION_SECRET"),
            shared_key=_env("RELAY_SHARED_KEY"),
            store_path=_env("RELAY_STATE_PATH", "STORE_PATH", default=DEFAULT_STATE_PATH),
            rate_limit_per_minute=max(1, limit),
            allowed_origins=origins,
            session_ttl_seconds=max(60, ttl),
        )


# ---------------------------------------------------------------------------
# 시간 · 직렬화 도우미
# ---------------------------------------------------------------------------


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _parse_iso(raw: Optional[str]) -> Optional[datetime]:
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(raw: str) -> bytes:
    return base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))


# ---------------------------------------------------------------------------
# 세션 토큰 (HMAC-SHA256, 24시간)
# ---------------------------------------------------------------------------


class AuthError(Exception):
    """인증 실패(만료·서명 불일치)."""


def issue_session_token(email: str, secret: str, ttl_seconds: int = SESSION_TTL_SECONDS) -> tuple[str, dict]:
    """이메일을 담은 HMAC 세션 토큰을 만든다. (토큰, 페이로드) 반환."""
    if not secret:
        raise RuntimeError("SESSION_SECRET이 설정되지 않았어요.")
    issued = int(time.time())
    payload = {
        "sub": email,
        "email": email,
        "iat": issued,
        "exp": issued + int(ttl_seconds),
    }
    body = _b64e(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signature = _b64e(hmac.new(secret.encode("utf-8"), body.encode("ascii"), hashlib.sha256).digest())
    return f"{body}.{signature}", payload


def verify_session_token(token: str, secret: str) -> dict:
    """세션 토큰을 검증하고 페이로드를 돌려준다. 실패하면 AuthError."""
    if not token or not secret:
        raise AuthError("세션 토큰이 없어요.")
    body, _, signature = token.partition(".")
    if not body or not signature:
        raise AuthError("세션 토큰 형식이 올바르지 않아요.")
    expected = _b64e(hmac.new(secret.encode("utf-8"), body.encode("utf-8"), hashlib.sha256).digest())
    if not hmac.compare_digest(signature.encode("utf-8"), expected.encode("utf-8")):
        raise AuthError("세션 토큰 서명이 맞지 않아요.")
    try:
        payload = json.loads(_b64d(body).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:  # pragma: no cover - 방어용
        raise AuthError("세션 토큰을 읽을 수 없어요.") from exc
    if int(payload.get("exp", 0)) <= int(time.time()):
        raise AuthError("세션 토큰이 만료됐어요.")
    return payload


# ---------------------------------------------------------------------------
# 구글 ID 토큰 검증
# ---------------------------------------------------------------------------


def verify_google_id_token(id_token: str, audience: str) -> dict:
    """구글 ID 토큰을 검증하고 클레임을 돌려준다. 실패하면 ValueError."""
    from google.auth.transport import requests as google_requests
    from google.oauth2 import id_token as google_id_token

    claims = google_id_token.verify_oauth2_token(id_token, google_requests.Request(), audience)
    issuer = claims.get("iss")
    if issuer not in ("accounts.google.com", "https://accounts.google.com"):
        raise ValueError("구글 발급 토큰이 아니에요.")
    return claims


# ---------------------------------------------------------------------------
# 저장소 (JSON · 원자적 쓰기 · 최대 100건)
# ---------------------------------------------------------------------------


class Store:
    """JSON 파일 한 개에 대화 항목을 보관한다."""

    def __init__(self, path: str, max_items: int = MAX_ITEMS):
        self.path = Path(path)
        self.max_items = max_items
        self.lock = threading.RLock()
        self._data: dict[str, Any] = {"version": 1, "items": []}
        self._load()

    # -- 파일 입출력 ----------------------------------------------------
    def _load(self) -> None:
        try:
            with self.path.open("r", encoding="utf-8") as handle:
                data = json.load(handle)
        except FileNotFoundError:
            return
        except (json.JSONDecodeError, OSError, UnicodeDecodeError):
            # 깨진 파일은 옆으로 치워 두고 빈 상태로 시작한다.
            try:
                self.path.replace(self.path.with_suffix(self.path.suffix + ".corrupt"))
            except OSError:
                pass
            return
        if isinstance(data, dict) and isinstance(data.get("items"), list):
            self._data = {"version": 1, "items": [item for item in data["items"] if isinstance(item, dict)]}

    def _save_locked(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=self.path.name + ".", suffix=".tmp", dir=str(self.path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(self._data, handle, ensure_ascii=False, indent=2)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.path)  # 원자적 교체
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def save(self) -> None:
        with self.lock:
            self._save_locked()

    # -- 조회 -----------------------------------------------------------
    def all(self) -> list[dict]:
        with self.lock:
            return [dict(item) for item in self._data["items"]]

    def raw(self) -> list[dict]:
        """잠금 안에서 쓰는 내부 리스트(복사 없음)."""
        return self._data["items"]

    def get(self, item_id: str) -> Optional[dict]:
        with self.lock:
            for item in self._data["items"]:
                if item.get("id") == item_id:
                    return item
            return None

    # -- 변경 -----------------------------------------------------------
    def add(self, item: dict) -> dict:
        with self.lock:
            self._data["items"].append(item)
            self._trim_locked()
            self._save_locked()
            return item

    def _trim_locked(self) -> None:
        """최대 건수 유지. 대기 중·미확인 항목은 지우지 않는다."""
        items = self._data["items"]
        while len(items) > self.max_items:
            victim_index = None
            oldest_key: tuple[str, int] | None = None
            for index, item in enumerate(items):
                if item.get("status") != "done" or not item.get("acked"):
                    continue  # pending·미확인은 보존
                key = (str(item.get("created_at", "")), index)
                if oldest_key is None or key < oldest_key:
                    oldest_key, victim_index = key, index
            if victim_index is None:
                break  # 지울 수 있는 항목이 없으면 그대로 둔다
            items.pop(victim_index)


# ---------------------------------------------------------------------------
# 요청 제한 (분당)
# ---------------------------------------------------------------------------


class RateLimiter:
    def __init__(self, limit_per_minute: int, window_seconds: float = 60.0):
        self.limit = max(1, int(limit_per_minute))
        self.window = float(window_seconds)
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, identity: str) -> Optional[float]:
        """허용되면 None, 제한되면 남은 대기 초를 돌려준다."""
        now = time.monotonic()
        with self._lock:
            bucket = self._hits.setdefault(identity, deque())
            while bucket and now - bucket[0] >= self.window:
                bucket.popleft()
            if len(bucket) >= self.limit:
                return max(0.001, self.window - (now - bucket[0]))
            bucket.append(now)
            return None

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


# ---------------------------------------------------------------------------
# 항목 만들기 · 회의 본문
# ---------------------------------------------------------------------------


def new_item(
    *,
    message: str,
    source: str,
    meeting_id: Optional[str] = None,
    topic: Optional[str] = None,
    turn_index: Optional[int] = None,
    max_turns: Optional[int] = None,
) -> dict:
    """항목 한 건을 만든다(저장은 호출한 쪽에서)."""
    turns_left = None
    if max_turns is not None:
        # 1회 질문(max_turns=1)은 0 → "더 진행할 턴 없음"
        turns_left = max(0, int(max_turns) - int(turn_index or 1))
    return {
        "id": uuid.uuid4().hex[:16],
        "message": message,
        "source": source,
        "status": "pending",
        "reply": None,
        "created_at": _iso(_now()),
        "replied_at": None,
        "acked": False,
        "meeting_id": meeting_id,
        "topic": topic,
        "turn_index": turn_index,
        "max_turns": max_turns,
        "turns_left": turns_left,
    }


def meeting_turn_message(*, turn_index: int, max_turns: int, topic: str, previous: Optional[dict] = None) -> str:
    """회의 n번째 턴 본문. 머리말 + 상대 직전 답변 인용."""
    lines = [f"[자동 회의 {turn_index}/{max_turns}] 주제: {topic}"]
    if previous and previous.get("reply"):
        previous_label = SPEAKER_LABEL.get(previous.get("source", ""), "상대")
        quoted = "\n".join("> " + line for line in str(previous["reply"]).strip().splitlines())
        lines += ["", f"상대({previous_label}) 직전 답변:", quoted, ""]
    if turn_index >= max_turns:
        lines.append("마지막 턴입니다. 여기까지 논의를 정리해 최종 결론과 다음 할 일을 3~6문장으로 정리해 주세요.")
    else:
        lines.append("위 답변을 이어받아 네 관점에서 보완해 주세요. 3~6문장으로 간결하게 답해 주세요.")
    return "\n".join(lines)


def _sort_by_created(items: list[dict]) -> list[dict]:
    return sorted(items, key=lambda item: str(item.get("created_at", "")))


def _public(item: dict) -> dict:
    return {
        "id": item.get("id"),
        "message": item.get("message"),
        "source": item.get("source"),
        "status": item.get("status"),
        "reply": item.get("reply"),
        "created_at": item.get("created_at"),
        "replied_at": item.get("replied_at"),
        "acked": bool(item.get("acked")),
        "meeting_id": item.get("meeting_id"),
        "topic": item.get("topic"),
        "turn_index": item.get("turn_index"),
        "max_turns": item.get("max_turns"),
        "turns_left": item.get("turns_left"),
    }


def _parse_sources(raw: Optional[str]) -> list[str]:
    if not raw:
        return []
    wanted = [part.strip() for part in raw.split(",") if part.strip()]
    unknown = [source for source in wanted if source not in SOURCES]
    if unknown:
        raise HTTPException(status_code=422, detail=f"알 수 없는 source: {', '.join(unknown)}")
    return wanted


# ---------------------------------------------------------------------------
# 요청 모델
# ---------------------------------------------------------------------------


class GoogleAuthRequest(BaseModel):
    id_token: str = Field(min_length=8, max_length=8192)


class SendRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    target: Literal["muse", "pickle"] = "muse"
    source: Optional[Literal["web", "agent-room"]] = None
    meeting_turns: int = Field(default=1, ge=MIN_MEETING_TURNS, le=MAX_MEETING_TURNS)
    topic: Optional[str] = Field(default=None, max_length=400)


class ReplyRequest(BaseModel):
    id: str = Field(min_length=1, max_length=64)
    reply: str = Field(min_length=1, max_length=8000)


class AckRequest(BaseModel):
    id: Optional[str] = Field(default=None, max_length=64)
    ids: Optional[list[str]] = None


# ---------------------------------------------------------------------------
# 앱 만들기
# ---------------------------------------------------------------------------


def create_app(settings: Optional[Settings] = None) -> FastAPI:
    settings = settings or Settings.from_env()

    app = FastAPI(
        title="AI 비서실 릴레이",
        version="1.0.0",
        description="피클AI · 메타 뮤즈 · 사람 사이의 대화 중계 서버",
    )
    app.state.settings = settings
    app.state.store = Store(settings.store_path)
    app.state.rate_limiter = RateLimiter(settings.rate_limit_per_minute)
    app.state.google_verifier = verify_google_id_token

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins or ["*"],
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization", "X-API-Key"],
        expose_headers=["Retry-After"],
    )

    # -- 요청 제한 ------------------------------------------------------
    @app.middleware("http")
    async def rate_limit_middleware(request: Request, call_next):
        path = request.url.path
        if path.startswith("/api/"):
            identity = _rate_identity(request, settings)
            retry_after = request.app.state.rate_limiter.check(identity)
            if retry_after is not None:
                seconds = max(1, math.ceil(retry_after))
                return JSONResponse(
                    status_code=429,
                    content={"ok": False, "detail": f"요청이 너무 많아요. {seconds}초 뒤에 다시 시도해 주세요."},
                    headers={"Retry-After": str(seconds)},
                )
        return await call_next(request)

    # -- 인증 도우미 ----------------------------------------------------
    def require_auth(request: Request) -> dict:
        return _authenticate(request, request.app.state.settings)

    # -- 상태 -----------------------------------------------------------
    @app.get("/health")
    def health():
        return {"ok": True, "service": "ai-office-relay", "items": len(app.state.store.all())}

    @app.get("/")
    def root():
        return {"ok": True, "service": "ai-office-relay", "docs": "/docs"}

    # -- 로그인 ---------------------------------------------------------
    @app.post("/api/auth/google")
    def auth_google(payload: GoogleAuthRequest, request: Request):
        if not settings.google_client_id:
            raise HTTPException(status_code=500, detail="GOOGLE_CLIENT_ID가 설정되지 않았어요.")
        if not settings.session_secret:
            raise HTTPException(status_code=500, detail="SESSION_SECRET이 설정되지 않았어요.")
        if not settings.allowed_emails:
            # 허용 목록이 비어 있으면 아무나 통과시키지 않는다(닫힌 기본값).
            raise HTTPException(status_code=500, detail="ALLOWED_EMAILS가 설정되지 않았어요.")
        verifier = request.app.state.google_verifier
        try:
            claims = verifier(payload.id_token, settings.google_client_id)
        except Exception:
            raise HTTPException(status_code=401, detail="구글 ID 토큰을 확인하지 못했어요.")
        if not isinstance(claims, dict):
            raise HTTPException(status_code=401, detail="구글 ID 토큰을 확인하지 못했어요.")
        audience = claims.get("aud")
        if audience and audience != settings.google_client_id:
            raise HTTPException(status_code=401, detail="이 서비스용 토큰이 아니에요.")
        if claims.get("email_verified") is False:
            raise HTTPException(status_code=401, detail="이메일 인증이 끝난 구글 계정이 필요해요.")
        email = str(claims.get("email") or "").strip().lower()
        if not email:
            raise HTTPException(status_code=401, detail="이메일을 확인하지 못했어요.")
        if settings.allowed_emails and email not in settings.allowed_emails:
            raise HTTPException(status_code=403, detail="허용된 계정이 아니에요.")

        token, payload_body = issue_session_token(email, settings.session_secret, settings.session_ttl_seconds)
        return {
            "ok": True,
            "token": token,
            "email": email,
            "name": claims.get("name"),
            "expires_in": settings.session_ttl_seconds,
            "expires_at": datetime.fromtimestamp(payload_body["exp"], timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z"),
        }

    @app.get("/api/auth/session")
    def auth_session(identity: dict = Depends(require_auth)):
        return {"ok": True, **identity}

    # -- 보내기(지시·회의 시작) ------------------------------------------
    @app.post("/api/muse-chat/send")
    def muse_chat_send(payload: SendRequest, identity: dict = Depends(require_auth)):
        store: Store = app.state.store
        message = payload.message.strip()
        if not message:
            raise HTTPException(status_code=422, detail="보낼 내용이 비어 있어요.")

        if payload.meeting_turns >= 2:
            topic = (payload.topic or message).strip()[:400]
            meeting_id = uuid.uuid4().hex[:12]
            item = new_item(
                message=meeting_turn_message(turn_index=1, max_turns=payload.meeting_turns, topic=topic),
                source="agent-room",  # 첫 턴은 항상 뮤즈(에이전트룸)
                meeting_id=meeting_id,
                topic=topic,
                turn_index=1,
                max_turns=payload.meeting_turns,
            )
            store.add(item)
            return {"ok": True, "kind": "meeting", "meeting_id": meeting_id, "item": _public(item), "queued": _public(item)}

        # 1회 질문: 회의 아님
        source = "pickle" if payload.target == "pickle" else (payload.source or "web")
        item = new_item(message=message, source=source, max_turns=payload.meeting_turns)
        store.add(item)
        return {"ok": True, "kind": "single", "meeting_id": None, "item": _public(item), "queued": None}

    # -- 신호(폴링) -----------------------------------------------------
    @app.get("/api/muse-chat/signal")
    def muse_chat_signal(source: Optional[str] = Query(default=None), identity: dict = Depends(require_auth)):
        wanted = _parse_sources(source)
        pending = [
            item
            for item in _sort_by_created(app.state.store.all())
            if item.get("status") == "pending" and (not wanted or item.get("source") in wanted)
        ]
        by_source = {name: 0 for name in SOURCES}
        for item in pending:
            by_source[item.get("source")] = by_source.get(item.get("source"), 0) + 1
        return {
            "ok": True,
            "has_pending": bool(pending),
            "pending_count": len(pending),
            "by_source": by_source,
            "oldest_id": pending[0]["id"] if pending else None,
            "server_time": _iso(_now()),
        }

    # -- 대기 항목 ------------------------------------------------------
    @app.get("/api/muse-chat/pending")
    def muse_chat_pending(
        source: Optional[str] = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        identity: dict = Depends(require_auth),
    ):
        wanted = _parse_sources(source)
        pending = [
            item
            for item in _sort_by_created(app.state.store.all())
            if item.get("status") == "pending" and (not wanted or item.get("source") in wanted)
        ]
        page = pending[:limit]
        return {"ok": True, "count": len(page), "total": len(pending), "items": [_public(item) for item in page]}

    # -- 답변 달기 ------------------------------------------------------
    @app.post("/api/muse-chat/reply")
    def muse_chat_reply(payload: ReplyRequest, identity: dict = Depends(require_auth)):
        store: Store = app.state.store
        reply_text = payload.reply.strip()
        if not reply_text:
            raise HTTPException(status_code=422, detail="답변이 비어 있어요.")

        queued: Optional[dict] = None
        with store.lock:
            item = store.get(payload.id)
            if item is None:
                raise HTTPException(status_code=404, detail="해당 id의 항목이 없어요.")

            # 무한루프 방지 ②: 이미 완료된 항목에 또 답해도 다음 턴을 새로 만들지 않는다.
            if item.get("status") == "done":
                return {"ok": True, "duplicate": True, "item": _public(item), "queued": None, "meeting_id": item.get("meeting_id")}

            item["status"] = "done"
            item["reply"] = reply_text
            item["replied_at"] = _iso(_now())

            meeting_id = item.get("meeting_id")
            turns_left = int(item.get("turns_left") or 0)
            if meeting_id and turns_left > 0:
                # 무한루프 방지 ③: 같은 회의에 대기 중인 턴이 있으면 추가 생성 금지
                has_pending_turn = any(
                    other.get("meeting_id") == meeting_id and other.get("status") == "pending"
                    for other in store.raw()
                )
                if not has_pending_turn:
                    next_index = int(item.get("turn_index") or 1) + 1
                    max_turns = int(item.get("max_turns") or next_index)
                    if next_index <= max_turns:
                        next_source = "pickle" if item.get("source") in MUSE_SOURCES else "agent-room"
                        queued_item = new_item(
                            message=meeting_turn_message(
                                turn_index=next_index,
                                max_turns=max_turns,
                                topic=str(item.get("topic") or ""),
                                previous=item,
                            ),
                            source=next_source,
                            meeting_id=meeting_id,
                            topic=item.get("topic"),
                            turn_index=next_index,
                            max_turns=max_turns,
                        )
                        store.raw().append(queued_item)
                        store._trim_locked()
                        queued = _public(queued_item)
            store._save_locked()

        return {"ok": True, "duplicate": False, "item": _public(item), "queued": queued, "meeting_id": item.get("meeting_id")}

    # -- 답변 모아 보기 --------------------------------------------------
    @app.get("/api/muse-chat/replies")
    def muse_chat_replies(
        source: Optional[str] = Query(default=None),
        meeting_id: Optional[str] = Query(default=None),
        ids: Optional[str] = Query(default=None),
        since: Optional[str] = Query(default=None),
        limit: int = Query(default=100, ge=1, le=200),
        identity: dict = Depends(require_auth),
    ):
        wanted = _parse_sources(source)
        wanted_ids = {part.strip() for part in ids.split(",") if part.strip()} if ids else None
        since_dt = _parse_iso(since)
        rows = []
        for item in _sort_by_created(app.state.store.all()):
            if item.get("status") != "done":
                continue
            if wanted and item.get("source") not in wanted:
                continue
            if meeting_id and item.get("meeting_id") != meeting_id:
                continue
            if wanted_ids is not None and item.get("id") not in wanted_ids:
                continue
            if since_dt is not None:
                replied = _parse_iso(item.get("replied_at"))
                if replied is None or replied <= since_dt:
                    continue
            rows.append(_public(item))
        page = rows[:limit]
        return {"ok": True, "count": len(page), "total": len(rows), "items": page}

    # -- 확인(ack) ------------------------------------------------------
    @app.post("/api/muse-chat/ack")
    def muse_chat_ack(payload: AckRequest, identity: dict = Depends(require_auth)):
        store: Store = app.state.store
        targets = list(payload.ids or [])
        if payload.id:
            targets.append(payload.id)
        if not targets:
            raise HTTPException(status_code=422, detail="확인할 id를 하나 이상 보내 주세요.")
        updated = []
        missing = []
        with store.lock:
            for item_id in targets:
                item = store.get(item_id)
                if item is None:
                    missing.append(item_id)
                    continue
                if not item.get("acked"):
                    item["acked"] = True
                updated.append(_public(item))
            store._save_locked()
        if not updated and missing:
            raise HTTPException(status_code=404, detail="해당 id의 항목이 없어요.")
        return {"ok": True, "updated": updated, "missing": missing}

    # -- 피드(읽기 전용) -------------------------------------------------
    @app.get("/api/agent-chat/feed")
    def agent_chat_feed(
        since: Optional[str] = Query(default=None),
        limit: int = Query(default=100, ge=1, le=200),
        identity: dict = Depends(require_auth),
    ):
        since_dt = _parse_iso(since)
        rows = []
        for item in _sort_by_created(app.state.store.all()):
            if since_dt is not None:
                created = _parse_iso(item.get("created_at"))
                if created is None or created <= since_dt:
                    continue
            rows.append(_public(item))
        page = rows[:limit]
        return {"ok": True, "count": len(page), "total": len(rows), "items": page, "server_time": _iso(_now())}

    return app


# ---------------------------------------------------------------------------
# 인증 · 요청 제한 신원
# ---------------------------------------------------------------------------


def _authenticate(request: Request, settings: Settings) -> dict:
    """X-API-Key 공용 키 또는 Bearer 세션 토큰."""
    api_key = request.headers.get("x-api-key")
    if api_key and settings.shared_key and hmac.compare_digest(
        api_key.encode("utf-8"), settings.shared_key.encode("utf-8")
    ):
        return {"kind": "shared-key", "email": None}

    header = request.headers.get("authorization") or ""
    if header.lower().startswith("bearer "):
        token = header[7:].strip()
        try:
            payload = verify_session_token(token, settings.session_secret)
        except AuthError as exc:
            raise HTTPException(status_code=401, detail=str(exc))
        return {"kind": "session", "email": payload.get("email")}

    raise HTTPException(
        status_code=401,
        detail="인증이 필요해요. 로그인 세션 토큰(Bearer)이나 X-API-Key를 보내 주세요.",
    )


def _rate_identity(request: Request, settings: Settings) -> str:
    api_key = request.headers.get("x-api-key") or ""
    if api_key:
        return "key:" + hashlib.sha256(api_key.encode("utf-8")).hexdigest()[:16]
    header = request.headers.get("authorization") or ""
    if header.lower().startswith("bearer "):
        return "token:" + hashlib.sha256(header[7:].strip().encode("utf-8")).hexdigest()[:16]
    client = request.client.host if request.client else "unknown"
    return "ip:" + client


# uvicorn main:app
app = create_app()
