from pydantic import BaseModel, Field
from typing import List, Optional
from datetime import datetime

class PQCStatus(BaseModel):
    label: str  # CRITICAL, WARNING, COMPLIANT, CERTIFIED
    is_pqc: bool
    details: str

class AssetCBOM(BaseModel):
    endpoint: str
    port: int
    tls_version: str
    cipher_suite: str
    key_exchange: str
    pqc_status: str
    qvs_score: int
    label: str
    recommended_action: str
    certificate_details: Optional[dict] = None

class ScanSummary(BaseModel):
    scan_id: str
    scanned_at: datetime
    target: str
    assets: List[AssetCBOM]
    risk_distribution: dict # {"Critical": 1, ...}

class ScanRequest(BaseModel):
    target: str # Domain or IP
    ports: Optional[List[int]] = [443, 8443, 4443, 500, 4500]
