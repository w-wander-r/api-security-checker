from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.core.database import get_db
from app.models.scan import Scan, Vulnerability
from app.schemas.scan import ScanCreate, ScanOut
from app.scanner.engine import run_scan

router = APIRouter()


@router.post("/", response_model=ScanOut, status_code=status.HTTP_201_CREATED)
async def trigger_scan(payload: ScanCreate, db: AsyncSession = Depends(get_db)):
    scan = Scan(target_url=payload.target_url, status="running")
    db.add(scan)
    await db.commit()
    await db.refresh(scan)

    try:
        report = await run_scan(payload.target_url)

        for finding in report["vulnerabilities"]:
            db.add(
                Vulnerability(
                    scan_id=scan.id,
                    endpoint=finding["endpoint"],
                    method=finding["method"],
                    vuln_type=finding["vuln_type"],
                    severity=finding["severity"],
                    payload_used=finding.get("payload_used"),
                    description=finding.get("description"),
                )
            )

        scan.status = report["status"]
        await db.commit()
        await db.refresh(scan)
        return scan
    except Exception as exc:
        scan.status = "failed"
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"scan failed: {exc!s}",
        ) from exc


@router.get("/", response_model=list[ScanOut])
async def list_scans(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Scan))
    return result.scalars().all()


@router.get("/{scan_id}", response_model=ScanOut)
async def get_scan(scan_id: int, db: AsyncSession = Depends(get_db)):
    scan = await db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="scan not found"
        )
    return scan
