from fastapi import APIRouter, Depends, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.core.database import get_db
from app.models.scan import Scan
from app.schemas.scan import ScanCreate, ScanOut
router = APIRouter()

@router.post("/", response_model=ScanOut, status_code=status.HTTP_201_CREATED)
async def trigger_scan(payload: ScanCreate, db: AsyncSession = Depends(get_db)):
    scan = Scan(target_url=payload.target_url, status="pending")
    db.add(scan)
    await db.commit()
    await db.refresh(scan)
    return scan

@router.get("/", response_model=list[ScanOut])
async def list_scans(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Scan))
    return result.scalars().all()