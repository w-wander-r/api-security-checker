from fastapi import FastAPI
from contextlib import asynccontextmanager
from app.core.database import engine
from app.models.scan import Base
from app.routers.scans import router

@asynccontextmanager
async def lifespan(app: FastAPI):
    #create tables on start. TODO: alembic for prod
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield

app = FastAPI(
    title="API Vulnerability Scanner",
    description="Automamated AppSec testings for APIs",
    version="0.1.0",
    lifespan=lifespan
)

app.include_router(router, prefix="/api/v1/scans", tags=["Scans"])

@app.get("/")
async def root():
    return {"message": "scanner is running"}