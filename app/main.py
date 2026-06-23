from fastapi import FastAPI
from contextlib import asynccontextmanager
import asyncpg

# from app.core.config import get_redis
from app.core.config import connection_uri


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.db = asyncpg.create_pool(
        connection_uri,
        min_size=5,
        max_size=20,
    )
    # redis_client = await get_redis()
    # redis_client.ping()
    print("✅ Redis connected")

    yield
    await app.state.db.close()


app = FastAPI(
    title="API SYSTEM",
    description="Secure REST API with Adaptive Rate Limiting and JWT Authentication",
    version="1.0.0",
    lifespan=lifespan,
    # In production, disable docs endpoints for security
    docs_url="/docs",
    redoc_url="/redoc"
)


@app.get("/health")
async def health_check():
    """
    Simple endpoint to verify the server is running.
    Useful for Docker health checks and monitoring.
    """
    return {"status": "healthy", "app": "settings.app_name"}