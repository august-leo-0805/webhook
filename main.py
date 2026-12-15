import os
import hmac
import hashlib
from collections import deque, OrderedDict
from fastapi import FastAPI, Request, Response, Header, HTTPException
from dotenv import load_dotenv

load_dotenv()

app = FastAPI()

TWITCH_WEBHOOK_SECRET = os.getenv("TWITCH_WEBHOOK_SECRET", "").encode("utf-8")
INTERNAL_SECRET = os.getenv("INTERNAL_SECRET", "")

# 중복 웹훅 방지용 메시지 ID 캐시 (최대 1,000개)
processed_message_ids: OrderedDict[str, bool] = OrderedDict()

# 디스코드 봇이 가져갈 때까지 이벤트를 임시 보관하는 큐 (최대 500개)
event_queue: deque[dict] = deque(maxlen=500)


def verify_twitch_signature(headers: dict, body: bytes) -> bool:
    """트위치 HMAC-SHA256 서명 검증"""
    lower_headers = {k.lower(): v for k, v in headers.items()}
    message_id = lower_headers.get("twitch-eventsub-message-id", "")
    timestamp = lower_headers.get("twitch-eventsub-message-timestamp", "")
    signature = lower_headers.get("twitch-eventsub-message-signature", "")

    if not (message_id and timestamp and signature):
        return False

    hmac_message = message_id.encode("utf-8") + timestamp.encode("utf-8") + body
    expected_hash = hmac.new(TWITCH_WEBHOOK_SECRET, hmac_message, hashlib.sha256).hexdigest()
    return hmac.compare_digest(f"sha256={expected_hash}", signature)


@app.get("/")
async def health_check():
    return {
        "status": "ok",
        "service": "Twitch EventSub Queue Relay",
        "pending_events": len(event_queue),
    }


@app.post("/twitch/callback")
async def twitch_eventsub_callback(request: Request):
    """트위치 EventSub 웹훅 수신 엔드포인트"""
    raw_body = await request.body()
    headers = dict(request.headers)

    if not verify_twitch_signature(headers, raw_body):
        raise HTTPException(status_code=403, detail="Invalid Twitch signature")

    message_type = request.headers.get("twitch-eventsub-message-type", "")
    message_id = request.headers.get("twitch-eventsub-message-id", "")
    data = await request.json()

    # 1. 웹훅 등록 소유권 확인 (Challenge)
    if message_type == "webhook_callback_verification":
        return Response(content=data["challenge"], media_type="text/plain", status_code=200)

    # 2. 구독 취소 통보
    if message_type == "revocation":
        print(f"[Revocation] {data.get('subscription')}")
        return Response(status_code=204)

    # 3. 방송 시작 알림을 큐에 적재
    if message_type == "notification":
        if message_id in processed_message_ids:
            return Response(status=204)

        processed_message_ids[message_id] = True
        if len(processed_message_ids) > 1000:
            processed_message_ids.popitem(last=False)

        if data.get("subscription", {}).get("type") == "stream.online":
            event_queue.append(data["event"])
            print(f"[Queued] 방송 시작 이벤트 적재: {data['event'].get('broadcaster_user_login')}")

        return Response(status=204)

    return Response(status=400)


@app.get("/internal/events")
async def pop_queued_events(x_internal_secret: str = Header(default="")):
    """디스코드 봇이 주기적으로 호출하여 대기 중인 이벤트를 모두 가져갑니다."""
    if not INTERNAL_SECRET or x_internal_secret != INTERNAL_SECRET:
        raise HTTPException(status_code=403, detail="Forbidden")

    events = []
    while event_queue:
        events.append(event_queue.popleft())

    return {"events": events}