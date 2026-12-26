from sqlalchemy import Column, Integer, String, DateTime, ForeignKey, Enum as SQLEnum
from sqlalchemy.orm import relationship, DeclarativeBase
from sqlalchemy.sql import func
import enum

class Base(DeclarativeBase):
    pass

class Severity(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class Scan(Base):
    __tablename__ = "scans"
    
    id = Column(Integer, primary_key=True, index=True)
    target_url = Column(String, nullable=False)
    status = Column(String, default="pending") # pending, running, completed, failed
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    vulnerabilities = relationship(
        "Vulnerability", 
        back_populates="scan", 
        lazy="selectin", 
        cascade="all, delete-orphan"
    )

class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    
    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id"))
    endpoint = Column(String, nullable=False)
    method = Column(String, nullable=False)
    vuln_type = Column(String, nullable=False) # e.g., "IDOR", "SQLi", "MassAssignment"
    severity = Column(SQLEnum(Severity), nullable=False)
    payload_used = Column(String, nullable=True)
    description = Column(String, nullable=True)
    
    scan = relationship("Scan", back_populates="vulnerabilities")