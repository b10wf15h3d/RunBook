"""Start RunBook: python -m app"""
import uvicorn

from app.config import settings


def main() -> None:
    # One worker only: the job runner lives inside this process.
    uvicorn.run("app.main:app", host=settings.bind, port=settings.port, workers=1)


if __name__ == "__main__":
    main()
