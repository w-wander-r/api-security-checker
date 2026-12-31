from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.core.config import settings
from app.core.database import engine
from app.models.scan import Base
from app.routers.scans import router

@asynccontextmanager
async def lifespan(app: FastAPI):
    async with engine.begin() as conn:  # TODO: alembic for prod
        await conn.run_sync(Base.metadata.create_all)
    yield

app = FastAPI(title=settings.APP_NAME, version="0.1.0", lifespan=lifespan,
              description="Automated AppSec testing for APIs")
app.add_middleware(CORSMiddleware, allow_origins=settings.CORS_ORIGINS.split(","),
                   allow_methods=["*"], allow_headers=["*"])
app.include_router(router, prefix="/api/v1/scans", tags=["Scans"])

@app.get("/")
async def root():
    return {"message": "scanner is running"}
