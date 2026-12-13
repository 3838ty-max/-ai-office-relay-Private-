# AI 비서실 릴레이 (ai-office-relay)

피클AI(앱) · 메타 뮤즈(웹) · 사람(웹) 사이의 대화를 중계하는 작은 FastAPI 서버입니다.
Render 무료 인스턴스(Free · $0/month)에서 돌아가도록 만들었습니다.

## 무엇을 하나

| 엔드포인트 | 하는 일 |
| --- | --- |
| `POST /api/auth/google` | 구글 ID 토큰 검증 → **24시간 HMAC 세션 토큰** 발급 (허용 이메일만) |
| `GET /api/auth/session` | 지금 세션 토큰이 살아 있는지 확인 |
| `POST /api/muse-chat/send` | 지시 보내기 · 자동 회의 열기 (`meeting_turns` 1~10) |
| `GET /api/muse-chat/signal` | 새 항목이 있는지 60초마다 확인용 신호 |
| `GET /api/muse-chat/pending` | 아직 답하지 않은 항목 (`?source=web,agent-room` / `?source=pickle`) |
| `POST /api/muse-chat/reply` | 항목에 답 달기 (완료되면 다음 턴을 큐에 넣음) |
| `GET /api/muse-chat/replies` | 완료된 답변 모아 보기 (`?ids=`, `?meeting_id=`, `?since=`) |
| `POST /api/muse-chat/ack` | 화면에 띄운 항목 확인 처리 |
| `GET /api/agent-chat/feed` | 에이전트 채팅방 피드 (대기+완료 · 시간순 · 읽기 전용) |

항목 필드: `id` · `message` · `source`(`web` / `agent-room` / `pickle`) · `status`(`pending` / `done`) ·
`reply` · `created_at` · `replied_at` · `acked` · `meeting_id` · `topic` · `turn_index` · `max_turns` · `turns_left`

## 자동 회의 규칙

- `meeting_turns` 1~10 (기본 1). **2 이상이면 회의**, 첫 턴은 `source="agent-room"`(뮤즈).
- `/reply` 로 `pending → done` 이 될 때만 다음 턴을 큐에 넣습니다.
- 뮤즈(`web`·`agent-room`) 다음은 `pickle`, `pickle` 다음은 `agent-room` 으로 번갈아 진행.
- 다음 턴 본문에는 `[자동 회의 n/max] 주제: ...` 와 **상대 직전 답변 인용**이 들어갑니다.
- `turns_left=0` 이면 종료.

무한루프 방지 3종:

1. 턴 상한 1~10 (범위 밖은 `422`)
2. 같은 `/reply` 를 두 번 보내도 다음 턴을 다시 만들지 않음 (`duplicate: true`)
3. 같은 회의에 `pending` 턴이 있으면 추가 생성하지 않음

## 저장 · 보안

- 상태는 **JSON 한 파일**(기본 `/tmp/ai_office_relay_state.json`, `RELAY_STATE_PATH` 로 변경)에
  `tempfile` + `os.replace` 로 **원자적** 저장합니다.
- 최대 **100건** 유지. `pending`·미확인(`acked=false`) 항목은 지우지 않습니다.
- 공용 키는 `X-API-Key` 헤더(`RELAY_SHARED_KEY`). 웹은 로그인 세션 토큰(`Authorization: Bearer`)을 씁니다.
- 분당 요청 제한(`RATE_LIMIT_PER_MINUTE`, 기본 120) 초과 시 **429 + `Retry-After`**.
- Render 무료 인스턴스는 15분 미사용 시 잠들고, 재시작하면 `/tmp` 가 비워질 수 있습니다(대화 기록 백업은 별도).

## 로컬 실행

```bash
cd ai-office-relay
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

export GOOGLE_CLIENT_ID="....apps.googleusercontent.com"
export ALLOWED_EMAILS="owner@example.com"
export SESSION_SECRET="$(python3 -c 'import secrets;print(secrets.token_urlsafe(32))')"
export RELAY_SHARED_KEY="$(python3 -c 'import secrets;print(secrets.token_urlsafe(32))')"

uvicorn main:app --reload --port 8000
pytest -q
```

## Render 배포

1. 이 폴더를 **Private** 저장소(`ai-office-relay`)로 올립니다.
2. Render → New → Blueprint → 저장소 선택. `render.yaml` 이 그대로 읽힙니다.
3. Environment 값 입력: `GOOGLE_CLIENT_ID`, `ALLOWED_EMAILS`, `RELAY_SHARED_KEY`, `ALLOWED_ORIGINS`.
   `SESSION_SECRET` 은 자동 생성됩니다.
4. 배포 후 **Instance Type 이 Free ($0/month)** 인지 확인하세요 (Starter $7 로 바뀌어 있으면 무료로 되돌립니다).
5. `https://<서비스>.onrender.com/health` 가 `{"ok": true, ...}` 를 돌려주면 준비 완료.

## 뮤즈용 클라이언트

```bash
export RELAY_BASE_URL="https://<서비스>.onrender.com"
export RELAY_SHARED_KEY="(32자 이상)"

python muse_relay.py signal
python muse_relay.py pending              # 기본: 내 몫(web,agent-room)
python muse_relay.py reply --id 3f2a1b9c0d8e4f67 --text "답변 본문"
python muse_relay.py feed --limit 20
```
