#!/usr/bin/env python3
"""muse_relay — 메타 뮤즈가 쓰는 작은 릴레이 클라이언트.

환경변수는 딱 두 개만 읽는다.
  RELAY_BASE_URL   예) https://ai-office-relay.onrender.com
  RELAY_SHARED_KEY 공용 키(32자 이상) — 코드·채팅에 남기지 말고 환경변수에서 읽는다.

사용법
  python muse_relay.py signal
  python muse_relay.py pending                 # 기본: 내 몫(web,agent-room)
  python muse_relay.py pending --source pickle  # 피클 몫(참고용)
  python muse_relay.py pending --source all     # 전체
  python muse_relay.py reply --id 3f2a1b9c0d8e4f67 --text "답변 본문"
  python muse_relay.py feed --limit 20
  python muse_relay.py signal --json        # 원본 JSON 그대로

모든 요청에 X-API-Key 헤더를 붙인다. 뮤즈는 source 가 web·agent-room 인 항목만 답하고,
pickle 항목은 피클이 가져간다(건드리지 않는다). 그래서 pending 의 기본값도 내 몫인
web,agent-room 이며, pickle 항목까지 보려면 --source all 을 쓴다.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Optional

TIMEOUT_SECONDS = 30
DEFAULT_PENDING_SOURCES = "web,agent-room"  # 뮤즈가 답할 몫
SPEAKER_LABEL = {"web": "메타 뮤즈", "agent-room": "메타 뮤즈", "pickle": "피클AI"}


class RelayError(RuntimeError):
    """릴레이가 오류를 돌려줬거나 연결하지 못했을 때."""

    def __init__(self, message: str, status: Optional[int] = None, retry_after: Optional[str] = None):
        super().__init__(message)
        self.status = status
        self.retry_after = retry_after


def base_url() -> str:
    value = os.getenv("RELAY_BASE_URL", "").strip().rstrip("/")
    if not value:
        raise RelayError("RELAY_BASE_URL 환경변수가 없어요. 예) https://ai-office-relay.onrender.com")
    return value


def shared_key() -> str:
    value = os.getenv("RELAY_SHARED_KEY", "").strip()
    if not value:
        raise RelayError("RELAY_SHARED_KEY 환경변수가 없어요.")
    return value


def _request(method: str, path: str, params: Optional[dict[str, Any]] = None, body: Optional[dict] = None) -> dict:
    url = base_url() + path
    if params:
        clean = {key: value for key, value in params.items() if value not in (None, "")}
        if clean:
            url += "?" + urllib.parse.urlencode(clean, doseq=True)
    data = None
    headers = {"X-API-Key": shared_key(), "Accept": "application/json"}
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            raw = response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        raw_error = exc.read().decode("utf-8", "replace")
        detail = raw_error
        try:
            detail = json.loads(raw_error).get("detail", raw_error)
        except (ValueError, AttributeError):
            pass
        raise RelayError(
            f"{exc.code} {detail}",
            status=exc.code,
            retry_after=exc.headers.get("Retry-After") if exc.headers else None,
        ) from exc
    except urllib.error.URLError as exc:
        raise RelayError(f"릴레이에 연결하지 못했어요: {exc.reason}") from exc
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise RelayError(f"릴레이 응답을 읽지 못했어요: {raw[:200]}") from exc


# ---------------------------------------------------------------------------
# 기능 4가지
# ---------------------------------------------------------------------------


def signal() -> dict:
    """새로 온 항목이 있는지 60초마다 확인할 때 쓴다."""
    return _request("GET", "/api/muse-chat/signal")


def pending(source: Optional[str] = None) -> dict:
    """아직 답하지 않은 항목 목록.

    source 를 비우면 뮤즈 몫(web,agent-room)만 본다.
    "all" 이면 전체, "pickle" 이면 피클 몫만.
    """
    if source is None or source == "":
        wanted: Optional[str] = DEFAULT_PENDING_SOURCES
    elif source == "all":
        wanted = None
    else:
        wanted = source
    return _request("GET", "/api/muse-chat/pending", params={"source": wanted})


def reply(item_id: str, text: str) -> dict:
    """항목 하나에 답한다. 이미 완료된 항목이면 duplicate=True 로 아무 일도 하지 않는다."""
    return _request("POST", "/api/muse-chat/reply", body={"id": item_id, "reply": text})


def feed(limit: int = 50, since: Optional[str] = None) -> dict:
    """에이전트 채팅방 피드(대기+완료, 시간순, 읽기 전용)."""
    return _request("GET", "/api/agent-chat/feed", params={"limit": limit, "since": since})


# ---------------------------------------------------------------------------
# 사람이 읽는 출력
# ---------------------------------------------------------------------------


def _short(text: Any, limit: int = 90) -> str:
    flat = " ".join(str(text or "").split())
    return flat if len(flat) <= limit else flat[: limit - 1] + "…"


def _header(message: str) -> str:
    return message.splitlines()[0] if message else ""


def format_signal(data: dict) -> str:
    if not data.get("has_pending"):
        return "[신호] 대기 중인 항목 없음"
    by = data.get("by_source") or {}
    return "[신호] 대기 {n}건 · web {web} / agent-room {room} / pickle {pickle}".format(
        n=data.get("pending_count", 0),
        web=by.get("web", 0),
        room=by.get("agent-room", 0),
        pickle=by.get("pickle", 0),
    )


def format_pending(data: dict) -> str:
    items = data.get("items") or []
    if not items:
        return "[대기] 항목 없음"
    lines = [f"[대기 {data.get('count', len(items))}건]"]
    for index, item in enumerate(items, 1):
        turn = ""
        if item.get("turn_index") and item.get("max_turns"):
            turn = f" · 회의 {item['turn_index']}/{item['max_turns']}"
        lines.append(
            f"{index}) id={item.get('id')} source={item.get('source')}{turn} · {item.get('created_at')}"
        )
        lines.append(f"   {_short(_header(item.get('message')))}")
    return "\n".join(lines)


def format_reply(data: dict) -> str:
    item = data.get("item") or {}
    if data.get("duplicate"):
        return f"[답변] id={item.get('id')} 는 이미 완료된 항목이에요. 다음 턴을 새로 만들지 않았습니다."
    lines = [f"[답변 등록] id={item.get('id')} → {item.get('status')}"]
    queued = data.get("queued")
    if queued:
        turn = ""
        if queued.get("turn_index") and queued.get("max_turns"):
            turn = f" (회의 {queued['turn_index']}/{queued['max_turns']})"
        lines.append(f"  다음 턴: id={queued.get('id')} source={queued.get('source')}{turn}")
    else:
        lines.append("  다음 턴 없음 · 회의 종료 또는 1회 질문")
    return "\n".join(lines)


def format_feed(data: dict) -> str:
    items = data.get("items") or []
    if not items:
        return "[피드] 비어 있음"
    lines = [f"[피드 {len(items)}건 · 시간순]"]
    for item in items:
        speaker = SPEAKER_LABEL.get(item.get("source", ""), item.get("source"))
        mark = "대기" if item.get("status") == "pending" else "완료"
        lines.append(f"- {item.get('created_at')} · {speaker}({mark}) · {_short(_header(item.get('message')), 70)}")
        if item.get("reply"):
            lines.append(f"    ↳ {_short(item.get('reply'), 110)}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="muse_relay",
        description="AI 비서실 릴레이 클라이언트(메타 뮤즈용). RELAY_BASE_URL·RELAY_SHARED_KEY 환경변수를 읽습니다.",
    )
    parser.add_argument("--json", action="store_true", help="사람이 읽는 형식 대신 원본 JSON 출력")
    sub = parser.add_subparsers(dest="command", required=True)

    # 서브커맨드 뒤에 붙는 --json 도 받아 준다(앞의 값은 덮어쓰지 않음)
    json_after = argparse.ArgumentParser(add_help=False)
    json_after.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help=argparse.SUPPRESS)

    sub.add_parser("signal", parents=[json_after], help="새 항목이 있는지 확인")

    pending_parser = sub.add_parser("pending", parents=[json_after], help="대기 항목 목록")
    pending_parser.add_argument(
        "--source",
        default=None,
        help="web, agent-room, pickle, all (기본: 내 몫 web,agent-room)",
    )

    reply_parser = sub.add_parser("reply", parents=[json_after], help="항목 하나에 답하기")
    reply_parser.add_argument("--id", required=True, dest="item_id", help="항목 id")
    reply_parser.add_argument("--text", required=True, help="답변 본문(3~6문장 권장)")

    feed_parser = sub.add_parser("feed", parents=[json_after], help="에이전트 채팅방 피드")
    feed_parser.add_argument("--limit", type=int, default=50, help="가져올 최대 건수(기본 50)")
    feed_parser.add_argument("--since", default=None, help="이 시각 이후 항목만(ISO 8601)")

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "signal":
            data = signal()
            print(json.dumps(data, ensure_ascii=False) if args.json else format_signal(data))
        elif args.command == "pending":
            data = pending(args.source)
            print(json.dumps(data, ensure_ascii=False, indent=2) if args.json else format_pending(data))
        elif args.command == "reply":
            data = reply(args.item_id, args.text)
            print(json.dumps(data, ensure_ascii=False, indent=2) if args.json else format_reply(data))
        elif args.command == "feed":
            data = feed(limit=args.limit, since=args.since)
            print(json.dumps(data, ensure_ascii=False, indent=2) if args.json else format_feed(data))
        else:  # pragma: no cover - argparse 가 먼저 막는다
            print("알 수 없는 명령이에요.", file=sys.stderr)
            return 2
    except RelayError as exc:
        hint = f" (Retry-After {exc.retry_after}초)" if exc.retry_after else ""
        print(f"오류: {exc}{hint}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
