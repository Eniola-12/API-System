import os

import redis.asyncio as redis
from dotenv import load_dotenv
from fastapi import Request

load_dotenv()

DB_HOST = os.getenv("DB_HOST")
DB_USER = os.getenv("DB_USER")
DB_PASSWORD = os.getenv("DB_PASSWORD")
DB_NAME = os.getenv("DB_NAME")
DB_PORT = os.getenv("DB_PORT")

REDIS_HOST = os.getenv("REDIS_HOST")
REDIS_PASSWORD = os.getenv("REDIS_PASSWORD")
REDIS_PORT = os.getenv("REDIS_PORT")
REDIS_USER = os.getenv("REDIS_USER")

redis_url = f"redis://{REDIS_USER}:{REDIS_PASSWORD}@{REDIS_HOST}:{REDIS_PORT}/0"


def get_connection_uri() -> str:
    db_settings = {
        "DB_HOST": DB_HOST,
        "DB_USER": DB_USER,
        "DB_PASSWORD": DB_PASSWORD,
        "DB_NAME": DB_NAME,
        "DB_PORT": DB_PORT,
    }
    missing = [name for name, value in db_settings.items() if not value]
    if missing:
        raise RuntimeError(
            "Missing required database environment variables: "
            + ", ".join(missing)
        )

    return f"postgresql://{DB_USER}:{DB_PASSWORD}@{DB_HOST}:{DB_PORT}/{DB_NAME}"


async def get_db(request: Request):
    async with request.app.state.db.acquire() as conn:
        yield conn


async def get_redis():
    return redis.from_url(
        redis_url,
        decode_responses=True,
        encoding="utf-8",
    )



#model/service


# async def admin(db: asyncpg.connection):
#     db.execute("""""")
#
#
# @router.post(/admin)
# async def adminnnn(db = depends(get_db))
#     new_admin = await admin(db=db)
