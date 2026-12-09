"""Speech-to-text adapter (OpenAI-compatible /audio/transcriptions). Provider is a decision for the team (TODO-VERIFY).
Audio stays in memory only and is never written to disk or logged."""
import httpx
from fastapi import HTTPException
from ..config import settings


def sniff_audio(b: bytes) -> bool:
    """Check magic bytes so a renamed file can't masquerade as audio."""
    return (b[:4] == b"\x1aE\xdf\xa3" or b[:4] == b"OggS" or b[:4] == b"RIFF" or b[4:8] == b"ftyp"
            or b[:3] == b"ID3" or (len(b) > 1 and b[0] == 0xFF and (b[1] & 0xE0) == 0xE0))


def transcribe(audio: bytes, content_type: str) -> str:
    if not settings.stt_url:
        raise HTTPException(503, "Audio transcription is not configured. Use typed input or browser speech.")
    ext = "webm" if "webm" in content_type else "ogg" if "ogg" in content_type else "wav" if "wav" in content_type else "mp4"
    try:
        r = httpx.post(settings.stt_url, headers={"Authorization": f"Bearer {settings.stt_api_key}"},
                       data={"model": settings.stt_model}, files={"file": (f"chunk.{ext}", audio, content_type)}, timeout=15)
        r.raise_for_status()
        return str(r.json().get("text", ""))[: settings.max_text_chars]
    except Exception:
        raise HTTPException(502, "Transcription failed. Try typed input.")
