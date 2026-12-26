from pydantic import BaseModel, ConfigDict
from typing import Optional

class ScanCreate(BaseModel):
    target_url: str

class VulnerabilityOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    endpoint: str
    method: str
    vuln_type: str
    severity: str
    payload_used: Optional[str] = None
    description: Optional[str] = None

class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    target_url: str
    status: str
    vulnerabilities: list[VulnerabilityOut] = []