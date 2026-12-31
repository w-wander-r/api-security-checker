from datetime import datetime
from typing import Optional
from pydantic import BaseModel, ConfigDict, model_validator

class ScanCreate(BaseModel):
    target_url: str                       # base URL of the API
    spec_url: Optional[str] = None
    spec: Optional[str] = None            # uploaded file content, JSON or YAML
    auth_headers: dict[str, str] = {}     # user A (never stored)
    second_auth_headers: dict[str, str] = {}  # user B, for IDOR
    allow_writes: bool = False            # POST/PUT/PATCH change data

    @model_validator(mode="after")
    def one_spec(self):
        if self.spec and self.spec_url:
            raise ValueError("Send spec or spec_url, not both")
        return self

class VulnerabilityOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    endpoint: str
    method: str
    vuln_type: str
    severity: str
    confidence: str
    payload_used: Optional[str] = None
    description: Optional[str] = None

class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    target_url: str
    status: str
    error: Optional[str] = None
    endpoints_total: int = 0
    requests_sent: int = 0
    created_at: datetime
    finished_at: Optional[datetime] = None
    vulnerabilities: list[VulnerabilityOut] = []
