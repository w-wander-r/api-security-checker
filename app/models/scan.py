import enum
from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey, Enum as SQLEnum
from sqlalchemy.orm import relationship, DeclarativeBase
from sqlalchemy.sql import func

class Base(DeclarativeBase):
    pass

class Severity(str, enum.Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class Scan(Base):
    __tablename__ = "scans"
    id = Column(Integer, primary_key=True)
    target_url = Column(String, nullable=False)
    status = Column(String, default="pending")  # pending, running, completed, failed
    error = Column(Text)
    endpoints_total = Column(Integer, default=0)
    requests_sent = Column(Integer, default=0)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    finished_at = Column(DateTime(timezone=True))
    vulnerabilities = relationship("Vulnerability", back_populates="scan",
                                   lazy="selectin", cascade="all, delete-orphan")

class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    id = Column(Integer, primary_key=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), index=True)
    endpoint = Column(String, nullable=False)
    method = Column(String, nullable=False)
    vuln_type = Column(String, nullable=False)
    severity = Column(SQLEnum(Severity), nullable=False)
    confidence = Column(String, nullable=False)  # certain, firm, tentative
    payload_used = Column(String)
    description = Column(Text)
    scan = relationship("Scan", back_populates="vulnerabilities")