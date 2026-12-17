import os
import sys
import hmac
import hashlib
import logging
import xml.etree.ElementTree as ET
from collections import deque, OrderedDict
from fastapi import FastAPI, Request, Response, Header, HTTPException
from dotenv import load_dotenv

# 로깅 설정 (타임스탬프 + 레벨 + 즉시 출력)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("webhook_relay")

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
        logger.warning("[Twitch] 서명 검증용 필수 헤더 누락")
        return False

    hmac_message = message_id.encode("utf-8") + timestamp.encode("utf-8") + body
    expected_hash = hmac.new(TWITCH_WEBHOOK_SECRET, hmac_message, hashlib.sha256).hexdigest()
    return hmac.compare_digest(f"sha256={expected_hash}", signature)


def verify_youtube_signature(signature_header: str, body: bytes) -> bool:
    """유튜브(PubSubHubbub) HMAC-SHA1 서명 검증"""
    if not YOUTUBE_WEBHOOK_SECRET:
        return True  # 시크릿 미설정 시 통과
    if not signature_header or "=" not in signature_header:
        logger.warning("[YouTube] 서명 헤더 누락 또는 형식 오류")
        return False

    algo, signature = signature_header.split("=", 1)
    if algo != "sha1":
        logger.warning(f"[YouTube] 지원하지 않는 서명 알고리즘: {algo}")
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
        logger.warning("[Twitch] 유효하지 않은 서명 요청 차단 (403)")
        raise HTTPException(status_code=403, detail="Invalid Twitch signature")

    message_type = request.headers.get("twitch-eventsub-message-type", "")
    message_id = request.headers.get("twitch-eventsub-message-id", "")
    data = await request.json()

    # 1. 웹훅 등록 소유권 확인 (Challenge)
    if message_type == "webhook_callback_verification":
        logger.info(f"[Twitch] 웹훅 소유권 확인(Challenge) 응답 완료 (id={message_id})")
        return Response(content=data["challenge"], media_type="text/plain", status_code=200)

    # 2. 구독 취소 통보
    if message_type == "revocation":
        logger.warning(f"[Twitch] 구독 취소 통보 수신: {data.get('subscription')}")
        return Response(status_code=204)

    # 3. 방송 시작 알림을 큐에 적재
    if message_type == "notification":
        if message_id in processed_message_ids:
            logger.info(f"[Twitch] 중복 메시지 무시 (id={message_id})")
            return Response(status_code=204)

        processed_message_ids[message_id] = True
        if len(processed_message_ids) > 1000:
            processed_message_ids.popitem(last=False)

        sub_type = data.get("subscription", {}).get("type")
        if sub_type == "stream.online":
            event_payload = {
                "platform": "twitch",
                "event": data["event"],
            }
            event_queue.append(event_payload)
            logger.info(
                f"[Queued][Twitch] 방송 시작 이벤트 적재: {data['event'].get('broadcaster_user_login')} "
                f"(현재 큐: {len(event_queue)}개)"
            )
        else:
            logger.info(f"[Twitch] 처리 대상이 아닌 이벤트 수신: {sub_type}")

        return Response(status_code=204)

    logger.warning(f"[Twitch] 알 수 없는 message_type 수신: {message_type}")
    return Response(status_code=400)


@app.get("/youtube/callback")
async def youtube_verify_subscription(request: Request):
    """유튜브 웹훅 구독/해지 소유권 확인 (Challenge)"""
    params = request.query_params
    mode = params.get("hub.mode")
    challenge = params.get("hub.challenge")
    topic = params.get("hub.topic", "unknown")

    if mode in ("subscribe", "unsubscribe") and challenge:
        logger.info(f"[YouTube] 웹훅 {mode} 소유권 확인 응답 완료 (topic={topic})")
        return Response(content=challenge, media_type="text/plain", status_code=200)

    logger.warning(f"[YouTube] 잘못된 소유권 확인 요청 차단 (mode={mode})")
    raise HTTPException(status_code=400, detail="Invalid YouTube verification request")


@app.post("/youtube/callback")
async def youtube_webhook_callback(request: Request):
    """유튜브 새 영상 업로드/라이브 시작 XML 웹훅 수신 엔드포인트"""
    raw_body = await request.body()
    signature_header = request.headers.get("X-Hub-Signature", "")

    if not verify_youtube_signature(signature_header, raw_body):
        logger.warning("[YouTube] 유효하지 않은 서명 요청 차단 (403)")
        raise HTTPException(status_code=403, detail="Invalid YouTube signature")

    try:
        root = ET.fromstring(raw_body)
        entry = root.find(f"{ATOM_NS}entry")
        if entry is None:
            logger.info("[YouTube] entry 없는 XML 이벤트 무시 (영상 삭제 등)")
            return Response(status_code=204)

        video_id = entry.find(f"{YT_NS}videoId").text
        channel_id = entry.find(f"{YT_NS}channelId").text
        title = entry.find(f"{ATOM_NS}title").text
        updated = entry.find(f"{ATOM_NS}updated").text

        # 웹훅 단기 중복 수신 방지 (video_id + updated 조합)
        dedup_key = f"yt_{video_id}_{updated}"
        if dedup_key in processed_message_ids:
            logger.info(f"[YouTube] 중복 이벤트 무시: {dedup_key}")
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
        logger.info(
            f"[Queued][YouTube] 새 알림 이벤트 적재: {video_id} ({title}) "
            f"(현재 큐: {len(event_queue)}개)"
        )

    except Exception as e:
        logger.exception(f"[Error][YouTube] XML 파싱 오류: {e}")

    return Response(status_code=204)


@app.get("/internal/events")
async def pop_queued_events(x_internal_secret: str = Header(default="")):
    """디스코드 봇이 주기적으로 호출하여 대기 중인 이벤트를 모두 가져갑니다."""
    if not INTERNAL_SECRET or x_internal_secret != INTERNAL_SECRET:
        logger.warning("[Internal] 잘못된 내부 시크릿 키 접근 차단 (403)")
        raise HTTPException(status_code=403, detail="Forbidden")

    events = []
    while event_queue:
        events.append(event_queue.popleft())

    # 봇이 자주 폴링하므로, 실제로 전달할 이벤트가 있을 때만 로그 출력 (로그 도배 방지)
    if events:
        logger.info(f"[Internal] 디스코드 봇에 이벤트 {len(events)}개 전달 완료")

    return {"events": events}


if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("PORT", 8000))
    logger.info(f"웹훅 릴레이 서버 시작 (0.0.0.0:{port})")
    logger.info(
        f"환경 변수 로드 상태 - "
        f"TWITCH_SECRET: {'설정됨' if TWITCH_WEBHOOK_SECRET else '미설정'}, "
        f"YOUTUBE_SECRET: {'설정됨' if YOUTUBE_WEBHOOK_SECRET else '미설정'}, "
        f"INTERNAL_SECRET: {'설정됨' if INTERNAL_SECRET else '미설정'}"
    )
    uvicorn.run("main:app", host="0.0.0.0", port=port)