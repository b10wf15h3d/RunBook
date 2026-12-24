"""Start RunBook: python -m app"""
import uvicorn

from app.config import settings


def main() -> None:
    # One worker only: the job runner lives inside this process.
    # timeout_graceful_shutdown caps how long uvicorn waits for in-flight requests on Ctrl+C.
    # Without it, a browser holding the live-output SSE stream keeps the connection open forever
    # and the first Ctrl+C never exits; a few seconds is enough for normal requests to finish.
    uvicorn.run("app.main:app", host=settings.bind, port=settings.port, workers=1,
                timeout_graceful_shutdown=3)


if __name__ == "__main__":
    main()
