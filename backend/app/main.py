"""App entrypoint: FastAPI + security middleware + static PWA."""
from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from .config import settings
from .db import db_ok
from .routers import account, analyze, auth, report

settings.validate_for_env()
app = FastAPI(title="ScamShield API", version="1.0.0", docs_url=None if settings.env == "production" else "/docs", redoc_url=None)

app.add_middleware(CORSMiddleware, allow_origins=[o.strip() for o in settings.cors_origins.split(",") if o.strip()],
                   allow_methods=["GET", "POST", "DELETE"], allow_headers=["Content-Type", "Authorization"])

MAX_BODY = settings.max_audio_bytes + 100_000
# Static pages are script-light: no inline JS/CSS. Tesseract.js (OCR) loads from jsDelivr, language data from tessdata host.
CSP = ("default-src 'self'; script-src 'self' https://cdn.jsdelivr.net 'wasm-unsafe-eval'; worker-src 'self' blob:; "
       "connect-src 'self' https://cdn.jsdelivr.net https://tessdata.projectnaptha.com data:; img-src 'self' data: blob:; "
       "style-src 'self'; media-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    if settings.env == "production" and request.headers.get("x-forwarded-proto", "https") != "https":
        return RedirectResponse(str(request.url.replace(scheme="https")), status_code=307)  # HTTPS only
    cl = request.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > MAX_BODY:
        return JSONResponse({"detail": "Request too large"}, status_code=413)
    response = await call_next(request)
    response.headers.update({
        "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": CSP, "Permissions-Policy": "camera=(), geolocation=(), microphone=(self)"})
    if settings.env == "production":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.get("/health")
def health():
    # Booleans only: never expose secrets or which keys are set beyond on/off.
    return {"status": "ok", "db": db_ok(), "stt": bool(settings.stt_url), "llm": bool(settings.llm_api_key),
            "safe_browsing": bool(settings.safe_browsing_api_key)}


app.include_router(auth.router)
app.include_router(analyze.router)
app.include_router(report.router)
app.include_router(account.router)

FRONTEND_DIR = Path(__file__).resolve().parents[2] / "frontend"
if FRONTEND_DIR.exists():
    app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
