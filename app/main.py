import uvicorn
from fastapi import FastAPI
from fastapi.security import HTTPBearer
from fastapi.openapi.utils import get_openapi
from fastapi.staticfiles import StaticFiles
from contextlib import asynccontextmanager
import asyncpg
from app.core.config import DB_URL
from app.core.redis_client import redis_client
from app.core.database import create_tables
from app.middleware.jwt_middleware import JWTMiddleware
from app.middleware.rate_limiter import AdaptiveRateLimiter
from app.middleware.fixed_window_rate_limiter import FixedWindowRateLimiter
from app.routers import auth, users


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.db = await asyncpg.create_pool(
        # get_connection_uri(),
        DB_URL,
        min_size=5,
        max_size=20,
    )
    print("PostgreSQL connection pool created")

    # Separate, small pool dedicated to audit logging (request_logs /
    # rate_limit_violations writes in AdaptiveRateLimiter). Kept apart
    # from app.state.db so logging can never contend with request-handling
    # connections for the same finite pool — that contention was the root
    # cause of a deadlock at exactly max_size concurrent requests, where
    # every in-flight request's log write blocked waiting for a connection
    # that only a log write completing would free.
    app.state.log_db = await asyncpg.create_pool(
        DB_URL,
        min_size=2,
        max_size=5,
    )
    print("PostgreSQL logging connection pool created")

    #Create all tables if they don't exist
    # We pass the pool so create_tables can acquire a connection from it
    await create_tables(app.state.db)

    #Confirm Redis is reachable
    await redis_client.ping()
    print("Redis/Memurai connected")

    yield #Server runs here handling all requests

    #SHUTDOWN
    await app.state.db.close()
    await app.state.log_db.close()
    await redis_client.aclose()
    #print("All connections closed cleanly")


app = FastAPI(
    title="API SYSTEM",
    description="Secure REST API with Adaptive Rate Limiting and JWT Authentication",
    version="1.0.0",
    lifespan=lifespan,
    # In production, disable docs endpoints for security
    docs_url="/docs",
    redoc_url="/redoc",
)

# ─────────────────────────────────────────────────────────────
# CUSTOM OPENAPI SCHEMA — adds the Authorize button to Swagger UI
#
# By default, Swagger UI has no way of knowing your API uses
# JWT Bearer tokens. This function tells it explicitly by adding
# a "securitySchemes" definition to the OpenAPI specification.
#
# Once this is set up, Swagger shows a 🔒 "Authorize" button at
# the top of the /docs page. You paste your token there once,
# and Swagger automatically adds "Authorization: Bearer <token>"
# to every request — no manual header typing needed.
#
# app.openapi = custom_openapi replaces FastAPI's default schema
# generator with our custom one. FastAPI calls this function
# whenever it needs to generate the OpenAPI JSON.
# ─────────────────────────────────────────────────────────────
def custom_openapi():
    # Cache the schema after first generation —
    # no need to regenerate it on every request
    if app.openapi_schema:
        return app.openapi_schema

    openapi_schema = get_openapi(
        title="API SYSTEM",
        version="1.0.0",
        description="Secure REST API with Adaptive Rate Limiting and JWT Authentication",
        routes=app.routes,
    )

    # Add Bearer token security scheme.
    # "type": "http" means it goes in the HTTP Authorization header.
    # "scheme": "bearer" means the format is "Bearer <token>".
    # "bearerFormat": "JWT" is just documentation — tells developers
    # what kind of bearer token to expect.
    openapi_schema["components"]["securitySchemes"] = {
        "BearerAuth": {
            "type": "http",
            "scheme": "bearer",
            "bearerFormat": "JWT",
            "description": "Paste your JWT access token here. Get it from POST /auth/login"
        }
    }

    # Apply this security requirement globally to ALL routes.
    # Public routes like /auth/login don't actually enforce it —
    # that's handled by our JWTMiddleware's PUBLIC_ROUTES list.
    # This just tells Swagger UI to show the lock icon on every endpoint.
    openapi_schema["security"] = [{"BearerAuth": []}]

    app.openapi_schema = openapi_schema
    return app.openapi_schema


# Replace FastAPI's default openapi() method with our custom one
app.openapi = custom_openapi


# ── Register middleware ──────────────────────────────────────
# JWTMiddleware intercepts every request before it reaches
# any route function. It validates the Bearer token,
# checks the Redis blacklist, and attaches user info to
# request.state for use inside route functions.
#
# WHY add_middleware() instead of @app.middleware("http")?
# add_middleware() is the clean, class-based approach recommended
# for complex middleware like ours that needs its own state and methods.
# RATE LIMITER TOGGLE — for the fixed-window vs sliding-window
# comparison (Scenario 3 rerun). Exactly one of the next two lines
# should be active at a time; comment/uncomment to switch, restart
# uvicorn, then rerun DoSAttacker + LegitimateUserDuringDoS.
app.add_middleware(AdaptiveRateLimiter)          # sliding window (production default)
#app.add_middleware(FixedWindowRateLimiter)     # fixed window (comparison only)



app.add_middleware(JWTMiddleware)

app.include_router(auth.router)
app.include_router(users.router)

# Demo dashboard for the project defense — plain HTML/CSS/JS, no build
# step. Mounted here (rather than a separate static server) so it's
# same-origin with the API: no CORS setup, one process to start.
app.mount("/dashboard", StaticFiles(directory="dashboard", html=True), name="dashboard")


@app.get("/health")
async def health_check():
    """
    Simple endpoint to verify the server is running.
    Useful for Docker health checks and monitoring.
    """
    return {"status": "healthy", "app": "API SYSTEM"}


if __name__ == "__main__":
    uvicorn.run(
        app,
        port=8003
    )
