import os
import hmac
import hashlib
import xml.etree.ElementTree as ET
from collections import deque, OrderedDict
from fastapi import FastAPI, Request, Response, Header, HTTPException
from dotenv import load_dotenv

load_dotenv()

app = FastAPI()

TWITCH_WEBHOOK_SECRET = os.getenv("TWITCH_WEBHOOK_SECRET", "").encode("utf-8")
YOUTUBE_WEBHOOK_SECRET = os.getenv("YOUTUBE_WEBHOOK_SECRET", "").encode("utf-8")
INTERNAL_SECRET = os.getenv("INTERNAL_SECRET", "")

# 중복 웹훅 방지용 메시지 ID 캐시 (최대 1,000개)
processed_message_ids: OrderedDict[str, bool] = OrderedDict()

# 디스코드 봇이 가져갈 때까지 이벤트를 임시 보관하는 큐 (최대 500개)
event_queue: deque[dict] = deque(maxlen=500)

# 유튜브 XML 네임스페이스
ATOM_NS = "{http://www.w3.org/2005/Atom}"
YT_NS = "{http://www.youtube.com/xml/schemas/2015}"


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


def verify_youtube_signature(signature_header: str, body: bytes) -> bool:
    """유튜브(PubSubHubbub) HMAC-SHA1 서명 검증"""
    if not YOUTUBE_WEBHOOK_SECRET:
        return True  # 시크릿 미설정 시 통과
    if not signature_header or "=" not in signature_header:
        return False

    algo, signature = signature_header.split("=", 1)
    if algo != "sha1":
        return False

    expected_hash = hmac.new(YOUTUBE_WEBHOOK_SECRET, body, hashlib.sha1).hexdigest()
    return hmac.compare_digest(expected_hash, signature)


@app.get("/")
async def health_check():
    return {
        "status": "ok",
        "service": "Stream EventSub Queue Relay (Twitch & YouTube)",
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
        print(f"[Twitch Revocation] {data.get('subscription')}")
        return Response(status_code=204)

    # 3. 방송 시작 알림을 큐에 적재
    if message_type == "notification":
        if message_id in processed_message_ids:
            return Response(status_code=204)

        processed_message_ids[message_id] = True
        if len(processed_message_ids) > 1000:
            processed_message_ids.popitem(last=False)

        if data.get("subscription", {}).get("type") == "stream.online":
            event_payload = {
                "platform": "twitch",
                "event": data["event"],
            }
            event_queue.append(event_payload)
            print(f"[Queued][Twitch] 방송 시작 이벤트 적재: {data['event'].get('broadcaster_user_login')}")

        return Response(status_code=204)

    return Response(status_code=400)

@app.get("/youtube/callback")
async def youtube_verify_subscription(request: Request):
    """유튜브 웹훅 구독/해지 소유권 확인 (Challenge)"""
    params = request.query_params
    mode = params.get("hub.mode")
    challenge = params.get("hub.challenge")

    if mode in ("subscribe", "unsubscribe") and challenge:
        return Response(content=challenge, media_type="text/plain", status_code=200)
    raise HTTPException(status_code=400, detail="Invalid YouTube verification request")


@app.post("/youtube/callback")
async def youtube_webhook_callback(request: Request):
    """유튜브 새 영상 업로드/라이브 시작 XML 웹훅 수신 엔드포인트"""
    raw_body = await request.body()
    signature_header = request.headers.get("X-Hub-Signature", "")

    if not verify_youtube_signature(signature_header, raw_body):
        raise HTTPException(status_code=403, detail="Invalid YouTube signature")

    try:
        root = ET.fromstring(raw_body)
        entry = root.find(f"{ATOM_NS}entry")
        if entry is None:
            # 영상 삭제 등 entry가 없는 이벤트는 무시
            return Response(status_code=204)

        video_id = entry.find(f"{YT_NS}videoId").text
        channel_id = entry.find(f"{YT_NS}channelId").text
        title = entry.find(f"{ATOM_NS}title").text
        updated = entry.find(f"{ATOM_NS}updated").text

        # 웹훅 단기 중복 수신 방지 (video_id + updated 조합)
        dedup_key = f"yt_{video_id}_{updated}"
        if dedup_key in processed_message_ids:
            return Response(status_code=204)

        processed_message_ids[dedup_key] = True
        if len(processed_message_ids) > 1000:
            processed_message_ids.popitem(last=False)

        event_payload = {
            "platform": "youtube",
            "event": {
                "video_id": video_id,
                "channel_id": channel_id,
                "title": title,
                "updated": updated,
            },
        }
        event_queue.append(event_payload)
        print(f"[Queued][YouTube] 새 알림 이벤트 적재: {video_id} ({title})")

    except Exception as e:
        print(f"[Error][YouTube] XML 파싱 오류: {e}")

    return Response(status_code=204)

@app.get("/internal/events")
async def pop_queued_events(x_internal_secret: str = Header(default="")):
    """디스코드 봇이 주기적으로 호출하여 대기 중인 이벤트를 모두 가져갑니다."""
    if not INTERNAL_SECRET or x_internal_secret != INTERNAL_SECRET:
        raise HTTPException(status_code=403, detail="Forbidden")

    events = []
    while event_queue:
        events.append(event_queue.popleft())

    return {"events": events}

if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run("main:app", host="0.0.0.0", port=port)