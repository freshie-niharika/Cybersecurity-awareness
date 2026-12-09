"""Rolling transcript for live-call scoring. IN MEMORY ONLY, short TTL, wiped on 'end'.
Raw audio is never stored; only the last few thousand characters of text, and only during the call."""
import threading, time

_S: dict = {}
_L = threading.Lock()
MAX_CHARS, TTL, MAX_SESSIONS = 4000, 900, 2000


def append(sid: str, piece: str) -> str:
    now = time.monotonic()
    with _L:
        for k in [k for k, (_, t) in _S.items() if now - t > TTL]:
            del _S[k]
        if sid not in _S and len(_S) >= MAX_SESSIONS:
            del _S[min(_S, key=lambda k: _S[k][1])]
        text = (_S.get(sid, ("", 0))[0] + " " + piece).strip()[-MAX_CHARS:]
        _S[sid] = (text, now)
        return text


def end(sid: str) -> None:
    with _L:
        _S.pop(sid, None)
