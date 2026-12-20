"""FastAPI entry point for one loopback-bound demo process."""

from contextlib import asynccontextmanager
import os
import re
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from starlette.concurrency import run_in_threadpool
import app


@asynccontextmanager
async def lifespan(api):
    app.init()
    print("VEYRION · Local approver code:", app.PIN, flush=True)
    yield


api = FastAPI(
    title="VEYRION Replay",
    version="0.2.0",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
)


@api.middleware("http")
async def guard(request: Request, call_next):
    host = request.headers.get("host", "")
    if not re.fullmatch(r"(localhost|127\.0\.0\.1)(:\d{1,5})?", host):
        return JSONResponse({"error": "Local host required"}, 403)
    if request.method == "POST" and (
        request.headers.get("origin") != "http://" + host
        or request.headers.get("content-type") != "application/json"
    ):
        return JSONResponse({"error": "Same-origin JSON required"}, 403)
    response = await call_next(request)
    response.headers.update(
        {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": app.CSP,
        }
    )
    return response


@api.post("/api/{operation}")
async def operate(operation: str, request: Request):
    body = bytearray()
    async for part in request.stream():
        body.extend(part)
        if len(body) > (app.MAX_BODY if operation == "catalog" else 262144):
            return JSONResponse({"error": "File too large"}, 413)
    try:
        payload = app.parse_body(body)
    except (ValueError, RecursionError):
        return JSONResponse({"error": "Invalid JSON"}, 400)
    code, out = await run_in_threadpool(
        app.dispatch, request.headers.get("x-session"), operation, payload
    )
    return JSONResponse(out, code)


@api.get("/health")
def health():
    return {"ok": True, "mode": "synthetic", "database": app.storage.engine()}


@api.get("/{path:path}", include_in_schema=False)
def static(path: str):
    item = app.FILES.get("/" + path)
    if not item:
        return JSONResponse({}, 404)
    return FileResponse(app.BASE / "web" / item[0], media_type=item[1])


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(api, host="127.0.0.1", port=int(os.getenv("PORT", "8765")))
