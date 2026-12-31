from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.database import get_db
from app.models.scan import Scan
from app.schemas.scan import ScanCreate, ScanOut
from app.scanner.engine import run_scan
from app.scanner.http import check_target

router = APIRouter()

@router.post("/", response_model=ScanOut, status_code=status.HTTP_202_ACCEPTED)
async def trigger_scan(payload: ScanCreate, tasks: BackgroundTasks, db: AsyncSession = Depends(get_db)):
    try:
        await check_target(payload.target_url)
        if payload.spec_url:
            await check_target(payload.spec_url)
    except (ValueError, OSError) as e:
        raise HTTPException(400, str(e))
    scan = Scan(target_url=payload.target_url, status="pending")
    db.add(scan)
    await db.commit()
    await db.refresh(scan, ["created_at", "vulnerabilities"])
    tasks.add_task(run_scan, scan.id, payload)
    return scan

@router.get("/", response_model=list[ScanOut])
async def list_scans(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Scan).order_by(Scan.id.desc()).limit(50))
    return result.scalars().all()

@router.get("/{scan_id}", response_model=ScanOut)
async def get_scan(scan_id: int, db: AsyncSession = Depends(get_db)):
    scan = await db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    return scan
