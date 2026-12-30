"""Small process-local sliding-window limits for sensitive API routes."""

from collections import defaultdict, deque
from threading import Lock
from time import monotonic

from fastapi import HTTPException, Request, status

_events: dict[str, deque[float]] = defaultdict(deque)
_lock = Lock()


def client_ip(request: Request) -> str:
    # Use the socket peer. Forwarded headers are not trusted unless the app is
    # explicitly configured with trusted proxy middleware.
    return request.client.host if request.client else "unknown"


def enforce_rate_limit(request: Request, *, bucket: str, identity: str, limit: int, window_seconds: int) -> None:
    """Raise 429 with Retry-After when an identity exceeds its route limit."""
    key = f"{bucket}:{identity.strip().lower()}"
    now = monotonic()
    cutoff = now - window_seconds
    with _lock:
        events = _events[key]
        while events and events[0] <= cutoff:
            events.popleft()
        if len(events) >= limit:
            retry_after = max(1, int(window_seconds - (now - events[0])))
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many requests. Please try again later.",
                headers={"Retry-After": str(retry_after)},
            )
        events.append(now)


def enforce_ip_and_account_limit(request: Request, *, bucket: str, account: str, limit: int, window_seconds: int) -> None:
    enforce_rate_limit(request, bucket=f"{bucket}:ip", identity=client_ip(request), limit=limit, window_seconds=window_seconds)
    enforce_rate_limit(request, bucket=f"{bucket}:account", identity=account, limit=limit, window_seconds=window_seconds)
