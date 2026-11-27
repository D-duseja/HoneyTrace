
from fastapi import APIRouter, Request
from core.event_manager import log_event

router = APIRouter()


def record_request(request: Request, endpoint: str):
    log_event(
        "HTTP_REQUEST",
        source_ip=request.client.host if request.client else "unknown",
        service="http",
        method=request.method,
        endpoint=endpoint,
        user_agent=request.headers.get("user-agent", "unknown")
    )


@router.get("/")
async def home(request: Request):
    record_request(request, "/")

    return {
        "server": "HoneyTrace",
        "status": "online",
        "message": "Welcome"
    }


@router.get("/admin")
async def admin(request: Request):
    record_request(request, "/admin")

    return {
        "error": "Authentication required",
        "status": 401
    }


@router.get("/api/status")
async def status(request: Request):
    record_request(request, "/api/status")

    return {
        "status": "healthy",
        "service": "HoneyTrace"
    }


@router.post("/login")
async def login(request: Request):
    record_request(request, "/login")

    return {
        "status": "error",
        "message": "Invalid credentials"
    }
