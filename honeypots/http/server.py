import uvicorn
from fastapi import FastAPI

from config import HTTP_HOST, HTTP_PORT
from honeypots.http.routes import router

app = FastAPI(
    title="HoneyTrace HTTP Decoy",
    docs_url=None,
    redoc_url=None
)

app.include_router(router)


@app.get("/health")
async def health():
    return {"status": "running"}


def start_http_server():
    print(f"[+] HTTP honeypot listening on {HTTP_HOST}:{HTTP_PORT}")

    uvicorn.run(
        app,
        host=HTTP_HOST,
        port=HTTP_PORT,
        log_level="info"
    )


if __name__ == "__main__":
    start_http_server()