"""ai-office-relay 테스트.

실행: `pytest -q`  (ai-office-relay 폴더 안에서)
"""

from __future__ import annotations

import json
import urllib.request
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

import main as relay
import muse_relay

SHARED_KEY = "k" * 40
SECRET = "s" * 40
CLIENT_ID = "test-client.apps.googleusercontent.com"
ALLOWED = "owner@example.com"

API_KEY_HEADERS = {"X-API-Key": SHARED_KEY}


# ---------------------------------------------------------------------------
# 도우미 · 픽스처
# ---------------------------------------------------------------------------


class FakeGoogleVerifier:
    """구글 검증을 흉내 낸다. 실제 네트워크(구글 인증서) 없이 테스트."""

    def __init__(self, email: str = ALLOWED, verified: bool = True, audience: str = CLIENT_ID):
        self.email = email
        self.verified = verified
        self.audience = audience
        self.calls: list[str] = []

    def __call__(self, token: str, audience: str) -> dict:
        self.calls.append(token)
        if token == "invalid-token":
            raise ValueError("invalid token")
        return {
            "email": self.email,
            "email_verified": self.verified,
            "aud": self.audience,
            "iss": "accounts.google.com",
            "name": "송지원",
        }


@pytest.fixture
def make_app(tmp_path):
    counter = {"n": 0}

    def _make(**overrides):
        counter["n"] += 1
        defaults = dict(
            google_client_id=CLIENT_ID,
            allowed_emails=[ALLOWED],
            session_secret=SECRET,
            shared_key=SHARED_KEY,
            store_path=str(tmp_path / f"state-{counter['n']}.json"),
            rate_limit_per_minute=1000,
        )
        defaults.update(overrides)
        app = relay.create_app(relay.Settings(**defaults))
        app.state.google_verifier = FakeGoogleVerifier()
        app.state.verifier = app.state.google_verifier
        return app

    return _make


@pytest.fixture
def app(make_app):
    return make_app()


@pytest.fixture
def client(app):
    with TestClient(app) as test_client:
        yield test_client


def login(client: TestClient) -> str:
    response = client.post("/api/auth/google", json={"id_token": "valid-google-id-token"})
    assert response.status_code == 200, response.text
    return response.json()["token"]


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def send_meeting(client: TestClient, turns: int, message: str = "12월 체험단 자동화 회의 주제") -> dict:
    response = client.post(
        "/api/muse-chat/send",
        json={"message": message, "meeting_turns": turns},
        headers=API_KEY_HEADERS,
    )
    assert response.status_code == 200, response.text
    return response.json()


# ---------------------------------------------------------------------------
# 1. 로그인 · 세션 토큰
# ---------------------------------------------------------------------------


def test_google_login_returns_24h_session_token(client: TestClient):
    response = client.post("/api/auth/google", json={"id_token": "valid-google-id-token"})
    body = response.json()
    assert response.status_code == 200
    assert body["ok"] is True
    assert body["email"] == ALLOWED
    assert body["expires_in"] == 24 * 60 * 60

    token = body["token"]
    payload_part, _, signature = token.partition(".")
    assert signature and payload_part

    session = client.get("/api/auth/session", headers=bearer(token))
    assert session.status_code == 200
    assert session.json()["kind"] == "session"
    assert session.json()["email"] == ALLOWED

    claims = relay.verify_session_token(token, SECRET)
    assert claims["exp"] - claims["iat"] == 24 * 60 * 60
    assert claims["email"] == ALLOWED


def test_google_login_rejects_unlisted_email(make_app):
    app = make_app()
    app.state.google_verifier = FakeGoogleVerifier(email="someone@else.com")
    with TestClient(app) as client:
        response = client.post("/api/auth/google", json={"id_token": "valid-google-id-token"})
    assert response.status_code == 403


def test_google_login_rejects_invalid_token(client: TestClient):
    response = client.post("/api/auth/google", json={"id_token": "invalid-token"})
    assert response.status_code == 401
    assert "id_token" not in response.text  # 토큰 자체를 되돌려주지 않는다


def test_google_login_rejects_unverified_email(make_app):
    app = make_app()
    app.state.google_verifier = FakeGoogleVerifier(verified=False)
    with TestClient(app) as client:
        response = client.post("/api/auth/google", json={"id_token": "valid-google-id-token"})
    assert response.status_code == 401


def test_google_login_validates_request_body(client: TestClient):
    assert client.post("/api/auth/google", json={}).status_code == 422
    assert client.post("/api/auth/google", json={"id_token": "short"}).status_code == 422


def test_google_login_without_client_id_is_server_error(make_app):
    app = make_app(google_client_id="")
    with TestClient(app) as client:
        response = client.post("/api/auth/google", json={"id_token": "valid-google-id-token"})
    assert response.status_code == 500


def test_expired_and_tampered_session_tokens_are_rejected(client: TestClient):
    expired, _ = relay.issue_session_token(ALLOWED, SECRET, ttl_seconds=-60)
    assert client.get("/api/auth/session", headers=bearer(expired)).status_code == 401

    valid = login(client)
    tampered = valid[:-2] + ("aa" if valid[-2:] != "aa" else "bb")
    assert client.get("/api/auth/session", headers=bearer(tampered)).status_code == 401

    other_secret, _ = relay.issue_session_token(ALLOWED, "x" * 40)
    assert client.get("/api/auth/session", headers=bearer(other_secret)).status_code == 401


# ---------------------------------------------------------------------------
# 2. 키 인증
# ---------------------------------------------------------------------------


def test_shared_key_authentication(client: TestClient):
    response = client.get("/api/muse-chat/signal", headers=API_KEY_HEADERS)
    assert response.status_code == 200
    assert response.json()["has_pending"] is False

    session = client.get("/api/auth/session", headers=API_KEY_HEADERS)
    assert session.status_code == 200
    assert session.json()["kind"] == "shared-key"


@pytest.mark.parametrize(
    "path",
    [
        "/api/muse-chat/signal",
        "/api/muse-chat/pending",
        "/api/muse-chat/replies",
        "/api/agent-chat/feed",
        "/api/auth/session",
    ],
)
def test_read_endpoints_require_auth(client: TestClient, path: str):
    assert client.get(path).status_code == 401
    assert client.get(path, headers={"X-API-Key": "wrong-key"}).status_code == 401
    assert client.get(path, headers=bearer("not-a-token")).status_code == 401


def test_write_endpoints_require_auth(client: TestClient):
    assert client.post("/api/muse-chat/send", json={"message": "안녕"}).status_code == 401
    assert client.post("/api/muse-chat/reply", json={"id": "x", "reply": "y"}).status_code == 401
    assert client.post("/api/muse-chat/ack", json={"id": "x"}).status_code == 401


# ---------------------------------------------------------------------------
# 3. 1회 질문 흐름
# ---------------------------------------------------------------------------


def test_single_question_flow(client: TestClient):
    token = login(client)
    response = client.post(
        "/api/muse-chat/send",
        json={"message": "오늘 남은 일정 알려줘", "meeting_turns": 1, "target": "muse"},
        headers=bearer(token),
    )
    body = response.json()
    assert response.status_code == 200
    assert body["kind"] == "single"
    item = body["item"]
    assert item["source"] == "web"
    assert item["meeting_id"] is None
    assert item["status"] == "pending"
    assert item["turn_index"] is None
    assert item["turns_left"] == 1 - 1  # 1회 질문은 회의가 아니다

    # 뮤즈가 신호를 본다
    signal = client.get("/api/muse-chat/signal", headers=API_KEY_HEADERS).json()
    assert signal["has_pending"] is True
    assert signal["by_source"]["web"] == 1

    pending = client.get("/api/muse-chat/pending", params={"source": "web,agent-room"}, headers=API_KEY_HEADERS).json()
    assert pending["count"] == 1
    assert pending["items"][0]["id"] == item["id"]

    # 피클 쪽 대기 목록에는 보이지 않는다
    pickle_pending = client.get("/api/muse-chat/pending", params={"source": "pickle"}, headers=API_KEY_HEADERS).json()
    assert pickle_pending["count"] == 0

    # 답변
    replied = client.post(
        "/api/muse-chat/reply",
        json={"id": item["id"], "reply": "오후 3시 경품 응모, 저녁 7시 블로그 3편입니다."},
        headers=API_KEY_HEADERS,
    )
    reply_body = replied.json()
    assert replied.status_code == 200
    assert reply_body["item"]["status"] == "done"
    assert reply_body["item"]["replied_at"]
    assert reply_body["queued"] is None  # 1회 질문은 다음 턴 없음
    assert reply_body["duplicate"] is False

    # 답변 모아 보기
    replies = client.get("/api/muse-chat/replies", headers=API_KEY_HEADERS).json()
    assert replies["count"] == 1
    assert replies["items"][0]["reply"].startswith("오후 3시")

    # id 로 좁히기
    by_id = client.get("/api/muse-chat/replies", params={"ids": item["id"]}, headers=bearer(token)).json()
    assert by_id["count"] == 1
    assert client.get("/api/muse-chat/replies", params={"ids": "nope"}, headers=bearer(token)).json()["count"] == 0


def test_single_question_to_pickle_uses_pickle_source(client: TestClient):
    body = client.post(
        "/api/muse-chat/send",
        json={"message": "피클에게만 묻는 질문", "target": "pickle"},
        headers=API_KEY_HEADERS,
    ).json()
    assert body["item"]["source"] == "pickle"
    pickle_pending = client.get("/api/muse-chat/pending", params={"source": "pickle"}, headers=API_KEY_HEADERS).json()
    assert pickle_pending["count"] == 1


def test_ack_marks_items_and_is_idempotent(client: TestClient):
    token = login(client)
    item = client.post(
        "/api/muse-chat/send", json={"message": "확인 테스트"}, headers=bearer(token)
    ).json()["item"]

    acked = client.post("/api/muse-chat/ack", json={"id": item["id"]}, headers=bearer(token))
    assert acked.status_code == 200
    assert acked.json()["updated"][0]["acked"] is True

    again = client.post("/api/muse-chat/ack", json={"ids": [item["id"]]}, headers=bearer(token))
    assert again.status_code == 200
    assert again.json()["updated"][0]["acked"] is True

    feed_item = client.get("/api/agent-chat/feed", headers=bearer(token)).json()["items"][0]
    assert feed_item["acked"] is True

    assert client.post("/api/muse-chat/ack", json={}, headers=bearer(token)).status_code == 422
    assert client.post("/api/muse-chat/ack", json={"id": "missing"}, headers=bearer(token)).status_code == 404


# ---------------------------------------------------------------------------
# 4. 자동 회의 4턴
# ---------------------------------------------------------------------------


def test_meeting_runs_four_turns_and_stops(client: TestClient):
    body = send_meeting(client, 4, "12월 체험단 신청 자동화를 어떻게 굴릴까?")
    meeting_id = body["meeting_id"]
    first = body["item"]
    assert body["kind"] == "meeting"
    assert first["source"] == "agent-room"  # 첫 턴은 에이전트룸(뮤즈)
    assert first["message"].startswith("[자동 회의 1/4] 주제: 12월 체험단")
    assert (first["turn_index"], first["max_turns"], first["turns_left"]) == (1, 4, 3)

    sources = []
    for turn in range(1, 5):
        # 뮤즈는 web·agent-room, 피클은 pickle 만 본다
        source_filter = "web,agent-room" if turn % 2 == 1 else "pickle"
        pending = client.get(
            "/api/muse-chat/pending", params={"source": source_filter}, headers=API_KEY_HEADERS
        ).json()
        assert pending["count"] == 1, pending
        current = pending["items"][0]
        assert current["meeting_id"] == meeting_id
        assert current["turn_index"] == turn
        sources.append(current["source"])

        answer = f"{turn}번째 턴 답변입니다. 실행안 {turn}을 제안합니다."
        result = client.post(
            "/api/muse-chat/reply", json={"id": current["id"], "reply": answer}, headers=API_KEY_HEADERS
        ).json()
        assert result["item"]["status"] == "done"
        assert result["item"]["turns_left"] == 4 - turn

        if turn < 4:
            queued = result["queued"]
            assert queued is not None
            assert queued["message"].startswith(f"[자동 회의 {turn + 1}/4] 주제:")
            assert "직전 답변" in queued["message"]
            assert f"> {answer}" in queued["message"]  # 상대 직전 답변 인용
            assert queued["turns_left"] == 4 - (turn + 1)
            assert queued["meeting_id"] == meeting_id
        else:
            assert result["queued"] is None  # 마지막 턴 뒤 종료

    assert sources == ["agent-room", "pickle", "agent-room", "pickle"]
    assert client.get("/api/muse-chat/pending", headers=API_KEY_HEADERS).json()["count"] == 0

    feed = client.get("/api/agent-chat/feed", headers=API_KEY_HEADERS).json()
    meeting_items = [item for item in feed["items"] if item["meeting_id"] == meeting_id]
    assert [item["turn_index"] for item in meeting_items] == [1, 2, 3, 4]
    assert all(item["status"] == "done" for item in meeting_items)


def test_meeting_turn_alternation_uses_pickle_after_muse(client: TestClient):
    body = send_meeting(client, 2, "두 턴 회의")
    first = body["item"]
    result = client.post(
        "/api/muse-chat/reply", json={"id": first["id"], "reply": "뮤즈 첫 답변"}, headers=API_KEY_HEADERS
    ).json()
    assert result["queued"]["source"] == "pickle"

    pickle_item = client.get("/api/muse-chat/pending", params={"source": "pickle"}, headers=API_KEY_HEADERS).json()["items"][0]
    result = client.post(
        "/api/muse-chat/reply", json={"id": pickle_item["id"], "reply": "피클 마지막 답변"}, headers=API_KEY_HEADERS
    ).json()
    assert result["queued"] is None
    assert result["item"]["turns_left"] == 0


def test_duplicate_reply_does_not_create_a_second_turn(client: TestClient):
    body = send_meeting(client, 4, "중복 답변 방지")
    first = body["item"]

    first_result = client.post(
        "/api/muse-chat/reply", json={"id": first["id"], "reply": "첫 답변"}, headers=API_KEY_HEADERS
    ).json()
    assert first_result["queued"] is not None

    duplicate = client.post(
        "/api/muse-chat/reply", json={"id": first["id"], "reply": "첫 답변을 다시 보냄"}, headers=API_KEY_HEADERS
    )
    duplicate_body = duplicate.json()
    assert duplicate.status_code == 200
    assert duplicate_body["duplicate"] is True
    assert duplicate_body["queued"] is None
    assert duplicate_body["item"]["reply"] == "첫 답변"  # 덮어쓰지 않는다

    pending = client.get("/api/muse-chat/pending", headers=API_KEY_HEADERS).json()
    assert pending["count"] == 1
    assert [i["turn_index"] for i in pending["items"]] == [2]


def test_pending_turn_guard_blocks_extra_turn(make_app):
    app = make_app()
    with TestClient(app) as client:
        body = send_meeting(client, 6, "대기 턴 중복 생성 방지")
        meeting_id = body["meeting_id"]
        first = body["item"]

        # 이미 대기 중인 턴이 하나 더 있는 상태를 만든다(중복 큐잉 상황 재현)
        store: relay.Store = app.state.store
        duplicate_item = relay.new_item(
            message="[자동 회의 2/6] 주제: 대기 턴 중복 생성 방지",
            source="pickle",
            meeting_id=meeting_id,
            topic="대기 턴 중복 생성 방지",
            turn_index=2,
            max_turns=6,
        )
        store.add(duplicate_item)

        result = client.post(
            "/api/muse-chat/reply", json={"id": first["id"], "reply": "뮤즈 답변"}, headers=API_KEY_HEADERS
        ).json()
        assert result["queued"] is None  # 대기 턴이 있으니 새로 만들지 않는다

        pending = client.get("/api/muse-chat/pending", headers=API_KEY_HEADERS).json()
        assert pending["count"] == 1
        assert pending["items"][0]["id"] == duplicate_item["id"]


@pytest.mark.parametrize("turns", [0, -1, 11, 99])
def test_meeting_turns_out_of_range_is_422(client: TestClient, turns: int):
    response = client.post(
        "/api/muse-chat/send", json={"message": "범위 밖", "meeting_turns": turns}, headers=API_KEY_HEADERS
    )
    assert response.status_code == 422


def test_meeting_turns_boundaries_are_accepted(client: TestClient):
    assert send_meeting(client, 1)["kind"] == "single"
    assert send_meeting(client, 2)["kind"] == "meeting"
    assert send_meeting(client, 10)["kind"] == "meeting"


def test_reply_validation_and_missing_item(client: TestClient):
    assert client.post("/api/muse-chat/reply", json={"id": "없음", "reply": "x"}, headers=API_KEY_HEADERS).status_code == 404
    assert client.post("/api/muse-chat/reply", json={"id": "x", "reply": ""}, headers=API_KEY_HEADERS).status_code == 422
    assert client.post("/api/muse-chat/send", json={"message": ""}, headers=API_KEY_HEADERS).status_code == 422
    assert client.post("/api/muse-chat/send", json={"message": "  "}, headers=API_KEY_HEADERS).status_code == 422


# ---------------------------------------------------------------------------
# 5. 요청 제한 429
# ---------------------------------------------------------------------------


def test_rate_limit_returns_429_with_retry_after(make_app):
    app = make_app(rate_limit_per_minute=3)
    with TestClient(app) as client:
        for _ in range(3):
            assert client.get("/api/muse-chat/signal", headers=API_KEY_HEADERS).status_code == 200
        blocked = client.get("/api/muse-chat/signal", headers=API_KEY_HEADERS)
    assert blocked.status_code == 429
    retry_after = blocked.headers.get("Retry-After")
    assert retry_after is not None and int(retry_after) >= 1
    assert blocked.json()["ok"] is False


def test_rate_limit_is_per_identity(make_app):
    app = make_app(rate_limit_per_minute=2)
    with TestClient(app) as client:
        for _ in range(2):
            assert client.get("/api/muse-chat/signal", headers=API_KEY_HEADERS).status_code == 200
        assert client.get("/api/muse-chat/signal", headers=API_KEY_HEADERS).status_code == 429
        # 세션 토큰 사용자는 따로 센다
        token = login(client)
        assert client.get("/api/muse-chat/signal", headers=bearer(token)).status_code == 200


# ---------------------------------------------------------------------------
# 6. 저장소 (원자적 저장 · 100건 유지)
# ---------------------------------------------------------------------------


def test_store_is_atomic_json_file(make_app, tmp_path):
    app = make_app()
    with TestClient(app) as client:
        client.post("/api/muse-chat/send", json={"message": "저장 확인"}, headers=API_KEY_HEADERS)
    store_path = tmp_path / "state-1.json"
    data = json.loads(store_path.read_text(encoding="utf-8"))
    assert data["version"] == 1
    assert len(data["items"]) == 1
    leftovers = [p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")]
    assert leftovers == []


def test_store_keeps_only_100_items_and_drops_oldest_acked(make_app):
    app = make_app()
    store: relay.Store = app.state.store
    base = relay._now()
    for index in range(120):
        item = relay.new_item(message=f"old-{index}", source="web")
        item["status"] = "done"
        item["reply"] = "r"
        item["replied_at"] = relay._iso(base)
        item["acked"] = True
        item["created_at"] = relay._iso(base + timedelta(seconds=index))
        store.add(item)

    items = store.all()
    assert len(items) == 100
    messages = [item["message"] for item in items]
    assert "old-119" in messages
    assert "old-0" not in messages
    assert messages[0] == "old-20"


def test_store_preserves_pending_and_unacked_items(make_app):
    app = make_app()
    store: relay.Store = app.state.store
    base = relay._now()

    pending_ids = []
    for index in range(5):
        item = relay.new_item(message=f"pending-{index}", source="pickle")
        item["created_at"] = relay._iso(base + timedelta(seconds=index))
        store.add(item)
        pending_ids.append(item["id"])

    unanswered = relay.new_item(message="done-but-unacked", source="pickle")
    unanswered["status"] = "done"
    unanswered["reply"] = "r"
    unanswered["replied_at"] = relay._iso(base)
    unanswered["created_at"] = relay._iso(base)
    store.add(unanswered)

    for index in range(120):
        item = relay.new_item(message=f"done-{index}", source="web")
        item["status"] = "done"
        item["reply"] = "r"
        item["replied_at"] = relay._iso(base)
        item["acked"] = True
        item["created_at"] = relay._iso(base + timedelta(seconds=10 + index))
        store.add(item)

    items = store.all()
    assert len(items) == 100
    ids = {item["id"] for item in items}
    assert set(pending_ids) <= ids
    assert unanswered["id"] in ids
    assert len([item for item in items if item["status"] == "pending"]) == 5


def test_store_recovers_from_corrupt_file(make_app, tmp_path):
    path = tmp_path / "state-9.json"
    path.write_text("{not json", encoding="utf-8")
    app = make_app(store_path=str(path))
    assert app.state.store.all() == []
    assert (tmp_path / "state-9.json.corrupt").exists()


# ---------------------------------------------------------------------------
# 7. 피드 (읽기 전용)
# ---------------------------------------------------------------------------


def test_feed_is_read_only_and_in_time_order(client: TestClient):
    send_meeting(client, 2, "피드 정렬 확인")
    client.post("/api/muse-chat/send", json={"message": "1회 질문"}, headers=API_KEY_HEADERS)

    feed = client.get("/api/agent-chat/feed", headers=API_KEY_HEADERS).json()
    assert feed["count"] == 2
    created = [item["created_at"] for item in feed["items"]]
    assert created == sorted(created)

    # 읽기 전용: ack·status 를 바꾸지 않는다
    statuses = [(item["status"], item["acked"]) for item in feed["items"]]
    again = client.get("/api/agent-chat/feed", headers=API_KEY_HEADERS).json()
    assert [(item["status"], item["acked"]) for item in again["items"]] == statuses
    assert all(item["acked"] is False for item in again["items"])


def test_feed_since_filter_and_limit(client: TestClient):
    send_meeting(client, 1, "첫 항목")
    first_feed = client.get("/api/agent-chat/feed", headers=API_KEY_HEADERS).json()
    since = first_feed["server_time"]
    client.post("/api/muse-chat/send", json={"message": "두 번째 항목"}, headers=API_KEY_HEADERS)

    newer = client.get("/api/agent-chat/feed", params={"since": since}, headers=API_KEY_HEADERS).json()
    assert newer["count"] == 1
    assert newer["items"][0]["message"] == "두 번째 항목"
    assert client.get("/api/agent-chat/feed", params={"limit": 1}, headers=API_KEY_HEADERS).json()["count"] == 1


# ---------------------------------------------------------------------------
# 8. 항목 필드 · 알 수 없는 source
# ---------------------------------------------------------------------------


def test_item_has_all_spec_fields(client: TestClient):
    item = client.post("/api/muse-chat/send", json={"message": "필드 확인"}, headers=API_KEY_HEADERS).json()["item"]
    expected = {
        "id",
        "message",
        "source",
        "status",
        "reply",
        "created_at",
        "replied_at",
        "acked",
        "meeting_id",
        "topic",
        "turn_index",
        "max_turns",
        "turns_left",
    }
    assert expected <= set(item)


def test_unknown_source_filter_is_422(client: TestClient):
    assert client.get("/api/muse-chat/pending", params={"source": "slack"}, headers=API_KEY_HEADERS).status_code == 422
    assert client.get("/api/muse-chat/replies", params={"source": "slack"}, headers=API_KEY_HEADERS).status_code == 422


def test_cors_preflight_allows_configured_origin(make_app):
    app = make_app(allowed_origins=["https://example.github.io"])
    with TestClient(app) as client:
        response = client.options(
            "/api/muse-chat/signal",
            headers={
                "Origin": "https://example.github.io",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "X-API-Key",
            },
        )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "https://example.github.io"


# ---------------------------------------------------------------------------
# 9. muse_relay.py (뮤즈용 클라이언트)
# ---------------------------------------------------------------------------


class FakeHTTPResponse:
    def __init__(self, payload: dict):
        self._payload = json.dumps(payload, ensure_ascii=False).encode("utf-8")

    def read(self) -> bytes:
        return self._payload

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False


def _capture(monkeypatch, payload: dict) -> dict:
    captured: dict = {}

    def fake_urlopen(request, timeout=None):
        captured["url"] = request.full_url
        captured["method"] = request.get_method()
        captured["headers"] = {key.lower(): value for key, value in request.header_items()}
        captured["data"] = request.data
        return FakeHTTPResponse(payload)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    return captured


def test_muse_relay_reads_env_and_sends_api_key(monkeypatch):
    monkeypatch.setenv("RELAY_BASE_URL", "https://relay.example.com/")
    monkeypatch.setenv("RELAY_SHARED_KEY", "z" * 40)
    captured = _capture(monkeypatch, {"has_pending": True, "pending_count": 2, "by_source": {"web": 1, "agent-room": 1, "pickle": 0}})

    data = muse_relay.signal()
    assert data["has_pending"] is True
    assert captured["url"] == "https://relay.example.com/api/muse-chat/signal"
    assert captured["headers"]["x-api-key"] == "z" * 40
    assert captured["method"] == "GET"


def test_muse_relay_pending_reply_feed(monkeypatch):
    monkeypatch.setenv("RELAY_BASE_URL", "https://relay.example.com")
    monkeypatch.setenv("RELAY_SHARED_KEY", "z" * 40)

    captured = _capture(monkeypatch, {"ok": True, "count": 0, "items": []})
    muse_relay.pending()  # 기본값 = 뮤즈 몫
    assert "source=web%2Cagent-room" in captured["url"]

    muse_relay.pending("web,agent-room")
    assert "source=web%2Cagent-room" in captured["url"]

    muse_relay.pending("all")
    assert "source=" not in captured["url"]

    muse_relay.pending("pickle")
    assert "source=pickle" in captured["url"]

    captured = _capture(
        monkeypatch,
        {
            "ok": True,
            "duplicate": False,
            "item": {"id": "abc123", "status": "done"},
            "queued": {"id": "def456", "source": "pickle", "turn_index": 2, "max_turns": 4},
        },
    )
    data = muse_relay.reply("abc123", "답변 본문")
    assert captured["method"] == "POST"
    assert json.loads(captured["data"].decode("utf-8")) == {"id": "abc123", "reply": "답변 본문"}
    assert data["queued"]["source"] == "pickle"
    text = muse_relay.format_reply(data)
    assert "다음 턴" in text and "2/4" in text

    captured = _capture(monkeypatch, {"ok": True, "count": 1, "items": []})
    muse_relay.feed(limit=20)
    assert "limit=20" in captured["url"]


def test_muse_relay_formatters():
    signal_text = muse_relay.format_signal(
        {"has_pending": True, "pending_count": 3, "by_source": {"web": 1, "agent-room": 1, "pickle": 1}}
    )
    assert "3건" in signal_text

    pending_text = muse_relay.format_pending(
        {
            "count": 1,
            "items": [
                {
                    "id": "abc",
                    "source": "pickle",
                    "turn_index": 2,
                    "max_turns": 4,
                    "created_at": "2026-12-13T02:00:00.000000Z",
                    "message": "[자동 회의 2/4] 주제: 테스트\n\n상대(메타 뮤즈) 직전 답변:",
                }
            ],
        }
    )
    assert "id=abc" in pending_text
    assert "회의 2/4" in pending_text

    duplicate_text = muse_relay.format_reply({"duplicate": True, "item": {"id": "abc"}})
    assert "이미 완료" in duplicate_text

    feed_text = muse_relay.format_feed(
        {"items": [{"source": "pickle", "status": "done", "created_at": "t", "message": "m", "reply": "r"}]}
    )
    assert "피클AI" in feed_text


def test_muse_relay_requires_env(monkeypatch):
    monkeypatch.delenv("RELAY_BASE_URL", raising=False)
    monkeypatch.setenv("RELAY_SHARED_KEY", "z" * 40)
    with pytest.raises(muse_relay.RelayError):
        muse_relay.signal()

    monkeypatch.setenv("RELAY_BASE_URL", "https://relay.example.com")
    monkeypatch.delenv("RELAY_SHARED_KEY", raising=False)
    with pytest.raises(muse_relay.RelayError):
        muse_relay.signal()


def test_muse_relay_cli_exit_codes(monkeypatch, capsys):
    monkeypatch.delenv("RELAY_BASE_URL", raising=False)
    assert muse_relay.main(["signal"]) == 1
    assert "RELAY_BASE_URL" in capsys.readouterr().err

    monkeypatch.setenv("RELAY_BASE_URL", "https://relay.example.com")
    monkeypatch.setenv("RELAY_SHARED_KEY", "z" * 40)
    _capture(monkeypatch, {"has_pending": False, "pending_count": 0, "by_source": {}})
    assert muse_relay.main(["signal"]) == 0
    assert "대기 중인 항목 없음" in capsys.readouterr().out

    _capture(monkeypatch, {"has_pending": True, "pending_count": 1, "by_source": {"pickle": 1}})
    assert muse_relay.main(["signal", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["pending_count"] == 1


def test_google_login_requires_allowed_emails(make_app):
    app = make_app(allowed_emails=[])
    with TestClient(app) as client:
        response = client.post("/api/auth/google", json={"id_token": "valid-google-id-token"})
    assert response.status_code == 500
    assert "ALLOWED_EMAILS" in response.json()["detail"]


def test_verify_session_token_handles_garbage():
    # 형식이 깨졌거나 비-ASCII 가 섞인 토큰도 예외(AuthError)로 끝나야 한다
    for token in ["한글.토큰", "abc", "", "abc.", ".def", "a.b.c"]:
        with pytest.raises(relay.AuthError):
            relay.verify_session_token(token, SECRET)
