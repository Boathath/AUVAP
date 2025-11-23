"""CVE Candidate data model"""

import re
from dataclasses import dataclass, field, asdict
from typing import Optional, List


@dataclass
class CVECandidate:
    """Represents a vulnerability candidate for testing"""
    cve_id: str
    target: str                    # IP address
    port: str                      # Port number as string
    service: str                   # Service name (http, ssh, smb, etc.)
    version: Optional[str] = None  # Service version string
    
    # NVD enrichment fields (populated later)
    severity: Optional[str] = None           # LOW/MEDIUM/HIGH/CRITICAL
    cvss_score: Optional[float] = None       # CVSS v3 score
    cvss_vector: Optional[str] = None
    description: Optional[str] = None
    published_date: Optional[str] = None
    patch_available: Optional[bool] = None
    affected_cpes: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    
    # Metadata
    scan_source: str = "unknown"   # nessus, nmap, manual
    confidence: int = 50           # 0-100, how confident this CVE applies
    os_info: Optional[str] = None  # Operating System information
    scan_details: Optional[str] = None # Additional details from the scan
    
    def __post_init__(self):
        """Validate CVE ID format"""
        if not re.match(r'CVE-\d{4}-\d{4,}', self.cve_id):
            raise ValueError(f"Invalid CVE ID format: {self.cve_id}")
    
    def to_dict(self) -> dict:
        """Convert to dictionary for serialization"""
        return asdict(self)
    
    @classmethod
    def from_dict(cls, data: dict) -> 'CVECandidate':
        """Create from dictionary"""
        return cls(**data)
    
    def get_target_string(self) -> str:
        """Return target:port string"""
        return f"{self.target}:{self.port}"
