import os

import aioredis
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

connection_uri = f"postgresql+asyncpg://{DB_USER}:{DB_PASSWORD}@{DB_HOST}:{DB_PORT}/{DB_NAME}"
redis_url=f"redis://{REDIS_USER}:{REDIS_PASSWORD}@{REDIS_HOST}:{REDIS_PORT}/0"


async def get_db(request: Request):
    async with request.app.state.db.acquire() as conn:
        yield conn


# async def get_redis():
#     redis_client = aioredis.from_url(
#         redis_url,
#         decode_responses=True,
#         encoding="utf-8",
#     )
#
#     return redis_client

"""Basic connection example.
"""

import redis

r = redis.Redis(
    host='redis-13616.crce218.eu-central-1-1.ec2.cloud.redislabs.com',
    port=13616,
    decode_responses=True,
    username="default",
    password="FDocBFxaFyyMTNsXQfgLS7dzqFka3WnI",
)

success = r.set('foo', 'bar')
# True

result = r.get('foo')
print(result)
# >>> bar



#model/service


# async def admin(db: asyncpg.connection):
#     db.execute("""""")
#
#
# @router.post(/admin)
# async def adminnnn(db = depends(get_db))
#     new_admin = await admin(db=db)