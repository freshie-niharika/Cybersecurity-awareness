"""Analyzer endpoints. Inputs are validated and size-limited; nothing analyzed is stored."""
from typing import Optional
from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from ..config import settings
from ..schemas import AnalysisResult, CaseRequest, FeedbackRequest, LinkRequest, TextRequest
from ..security import rate_limit
from ..analyzers import pipeline, call_sessions, stt
from .. import local_db

router = APIRouter(prefix="/analyze", tags=["analyze"])


@router.post("/link", response_model=AnalysisResult, dependencies=[Depends(rate_limit("analyze", 30))])
def analyze_link(req: LinkRequest):
    try:
        return pipeline.analyze_link(req.url)
    except ValueError as e:
        raise HTTPException(422, str(e))


@router.post("/text", response_model=AnalysisResult, dependencies=[Depends(rate_limit("analyze", 30))])
def analyze_text(req: TextRequest):
    return pipeline.analyze_text(req.text, req.language_hint)


@router.post("/call-chunk", dependencies=[Depends(rate_limit("callchunk", 30))])
def analyze_call_chunk(
    session_id: str = Form(..., pattern=r"^[A-Za-z0-9-]{8,64}$"),
    transcript_piece: Optional[str] = Form(None, max_length=settings.max_text_chars),
    audio: Optional[UploadFile] = File(None),
    end: bool = Form(False),
):
    """One chunk of a user-initiated live call: EITHER transcript text OR a short audio clip.
    Audio is transcribed in memory and discarded immediately; only rolling text is kept (see call_sessions)."""
    if end:
        call_sessions.end(session_id)
        return {"status": "ended"}
    piece = (transcript_piece or "").strip()
    if audio is not None:
        data = audio.file.read(settings.max_audio_bytes + 1)
        if len(data) > settings.max_audio_bytes:
            raise HTTPException(413, "Audio chunk too large")
        if not stt.sniff_audio(data):
            raise HTTPException(415, "Unsupported or invalid audio")
        piece = (piece + " " + stt.transcribe(data, audio.content_type or "audio/webm")).strip()
        del data  # audio discarded after processing
    if not piece:
        raise HTTPException(422, "Send transcript_piece or audio")
    text = call_sessions.append(session_id, piece)
    return pipeline.analyze_call(text)


@router.post("/case", dependencies=[Depends(rate_limit("analyze_case", 20))])
def analyze_case(req: CaseRequest):
    try:
        return pipeline.analyze_case(
            text=req.text,
            url=req.url,
            phone=req.phone,
            call_transcript=req.call_transcript,
            lang=req.language_hint,
        )
    except ValueError as e:
        raise HTTPException(422, str(e))


@router.post("/feedback", dependencies=[Depends(rate_limit("feedback", 20))])
def submit_feedback(req: FeedbackRequest):
    """Stores anonymous verdict feedback (no raw content)."""
    local_db.record_feedback(req.modality, req.risk.value, req.category, req.helpful, req.note)
    return {"status": "recorded"}
