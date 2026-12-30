import os, tempfile

# Must be set before anything imports app.core: tests never touch your real database.
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{tempfile.mkdtemp()}/test.db"
os.environ["SCAN_ALLOWED_HOSTS"] = "localhost:3000"
os.environ["SCAN_RPS"] = "10000"

import pytest
from app.core.database import engine
from app.models.scan import Base

@pytest.fixture
async def db_tables():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    yield
    await engine.dispose()
