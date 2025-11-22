# Phase 2: Parsing & Enrichment

<objective>
Implement the vulnerability scan parsing and CVE enrichment layer. This phase enables the system to:
1. Parse Nessus and Nmap XML scan results
2. Extract CVE-to-service mappings
3. Enrich CVEs with NVD metadata (CVSS scores, descriptions, patch info)
4. Create structured CVE candidate objects for downstream processing

This is Phase 2 of 10, building on the core infrastructure from Phase 1.
</objective>

<context>
The CVE Pentest CLI needs to transform raw vulnerability scan output into actionable CVE candidates. This phase sits between scan import and LLM-based exploitation planning.

Phase 1 provided: Configuration system, abstract classes, RAG infrastructure, LLM providers
Phase 2 provides: Scan parsing, CVE mapping, NVD enrichment

The project is located at `/home/jay/Auvap/AUVAP_LLM/`.
</context>

<requirements>
## 1. Directory Structure Additions

Add these modules to the existing structure:
```
src/
├── parsers/
│   ├── __init__.py
│   ├── nessus_parser.py
│   ├── nmap_parser.py
│   └── cve_mapper.py
├── enrichers/
│   ├── __init__.py
│   └── nvd_enricher.py
└── models/
    ├── __init__.py
    └── cve_candidate.py
```

Add to `config/`:
```
config/
└── nvd_cache.json          # NVD data cache
```

Add to `tests/`:
```
tests/
├── test_nessus_parser.py
├── test_nvd_enricher.py
└── fixtures/
    ├── sample_nessus.xml
    └── sample_nmap.xml
```

## 2. Data Models

### CVECandidate (src/models/cve_candidate.py)

Create a dataclass representing a CVE candidate:

```python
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
```

## 3. CVE Service Mapper

### cve_mapper.py

Implement a mapping system between services and common CVEs:

```python
class CVEMapper:
    """Maps services to known CVEs based on heuristics"""
    
    # Hardcoded CVE mappings for common services
    SERVICE_CVE_MAP = {
        'ssh': [
            ('CVE-2018-15473', 'OpenSSH user enumeration', '<7.8'),
            ('CVE-2016-10009', 'OpenSSH privilege escalation', '<7.4'),
        ],
        'http': [
            ('CVE-2017-5638', 'Apache Struts2 RCE', 'Struts'),
            ('CVE-2021-44228', 'Log4Shell', 'Log4j'),
            ('CVE-2014-6271', 'Shellshock', 'Apache'),
        ],
        'smb': [
            ('CVE-2017-0144', 'EternalBlue SMBv1 RCE', 'SMBv1'),
            ('CVE-2020-0796', 'SMBGhost', 'SMBv3'),
        ],
        'rdp': [
            ('CVE-2019-0708', 'BlueKeep RCE', 'Windows'),
        ],
        'ftp': [
            ('CVE-2011-2523', 'vsftpd backdoor', 'vsftpd 2.3.4'),
        ],
        'mysql': [
            ('CVE-2012-2122', 'MySQL authentication bypass', '<5.6.6'),
        ],
        'postgresql': [
            ('CVE-2019-9193', 'PostgreSQL code execution', '<11.3'),
        ],
    }
    
    def map_service_to_cves(self, 
                           service: str, 
                           version: Optional[str] = None,
                           banner: Optional[str] = None) -> List[Tuple[str, int]]:
        """
        Map service to potential CVEs with confidence scores
        
        Returns:
            List of (cve_id, confidence) tuples
        """
        # Implementation should:
        # 1. Normalize service name (lowercase, strip whitespace)
        # 2. Look up in SERVICE_CVE_MAP
        # 3. If version provided, filter by version constraints
        # 4. Calculate confidence based on version match quality
        # 5. Return sorted by confidence (highest first)
```

Functions to implement:
- `map_service_to_cves(service, version, banner) -> List[Tuple[str, int]]`
- `parse_version_constraint(constraint: str, version: str) -> bool`
- `calculate_confidence(service, version, cve_info) -> int`

## 4. Nessus Parser

### nessus_parser.py

Implement Nessus XML parser:

```python
class NessusParser:
    """Parse Nessus XML scan results"""
    
    def __init__(self, cve_mapper: CVEMapper):
        self.cve_mapper = cve_mapper
        self.logger = logging.getLogger(__name__)
    
    def parse_file(self, file_path: Path) -> List[CVECandidate]:
        """
        Parse Nessus XML file and extract CVE candidates
        
        Args:
            file_path: Path to Nessus .nessus file
            
        Returns:
            List of CVECandidate objects
        """
        # Implementation steps:
        # 1. Parse XML using xml.etree.ElementTree
        # 2. Iterate through <ReportHost> elements
        # 3. For each host, extract target IP
        # 4. Iterate through <ReportItem> elements (ports/services)
        # 5. Extract: port, service name, plugin output, severity
        # 6. Look for explicit CVE mentions in plugin_output
        # 7. If no CVEs found, use CVEMapper to infer CVEs
        # 8. Create CVECandidate for each CVE found
        # 9. Return deduplicated list
    
    def _extract_service_info(self, report_item: Element) -> dict:
        """Extract service name and version from ReportItem"""
        # Parse port, svc_name, plugin_output attributes
        
    def _extract_cves_from_plugin(self, plugin_output: str) -> List[str]:
        """Extract CVE IDs from plugin output text using regex"""
        # Pattern: CVE-YYYY-NNNNN
        
    def _calculate_severity(self, risk_factor: str) -> str:
        """Convert Nessus risk factor to CVSS severity"""
        # None/Info -> LOW
        # Low -> LOW
        # Medium -> MEDIUM
        # High -> HIGH
        # Critical -> CRITICAL
```

Key parsing targets in Nessus XML:
- `<ReportHost name="192.168.79.128">` - Target IP
- `<ReportItem port="22" svc_name="ssh" severity="2">` - Service info
- `<plugin_output>OpenSSH 7.6p1</plugin_output>` - Version/banner
- `<cve>CVE-2018-15473</cve>` - Explicit CVE references
- `<risk_factor>Medium</risk_factor>` - Severity

## 5. Nmap Parser

### nmap_parser.py

Implement Nmap XML parser:

```python
class NmapParser:
    """Parse Nmap XML scan results"""
    
    def __init__(self, cve_mapper: CVEMapper):
        self.cve_mapper = cve_mapper
        self.logger = logging.getLogger(__name__)
    
    def parse_file(self, file_path: Path) -> List[CVECandidate]:
        """
        Parse Nmap XML file and extract CVE candidates
        
        Args:
            file_path: Path to Nmap XML output
            
        Returns:
            List of CVECandidate objects
        """
        # Implementation steps:
        # 1. Parse XML using xml.etree.ElementTree
        # 2. Iterate through <host> elements
        # 3. Extract <address addr="192.168.79.128" addrtype="ipv4"/>
        # 4. Iterate through <port> elements with state="open"
        # 5. Extract portid, protocol, service name, version
        # 6. Look for <script id="vulners"> for CVE mentions
        # 7. Use CVEMapper to infer CVEs from service/version
        # 8. Create CVECandidate objects
        # 9. Return deduplicated list
    
    def _parse_service_info(self, port: Element) -> dict:
        """Extract service info from port element"""
        
    def _extract_cves_from_scripts(self, port: Element) -> List[str]:
        """Extract CVEs from NSE script outputs (vulners, vulscan)"""
```

Key parsing targets in Nmap XML:
- `<host><address addr="192.168.79.128"/></host>` - Target IP
- `<port protocol="tcp" portid="80"><state state="open"/>` - Open port
- `<service name="http" product="Apache httpd" version="2.4.29"/>` - Service info
- `<script id="vulners" output="...CVE-2017-5638...">` - CVE mentions

## 6. NVD Enricher

### nvd_enricher.py

Implement NVD data enrichment:

```python
class NVDEnricher:
    """Enrich CVE candidates with NVD metadata"""
    
    def __init__(self, cache_file: Path):
        self.cache_file = cache_file
        self.cache = self._load_cache()
        self.logger = logging.getLogger(__name__)
    
    def enrich_cve(self, cve: CVECandidate) -> CVECandidate:
        """
        Enrich a single CVE with NVD data
        
        Priority sources:
        1. Local cache (config/nvd_cache.json)
        2. NVD API (if cache miss)
        3. Fallback to minimal data if API unavailable
        """
        # Implementation:
        # 1. Check cache for CVE ID
        # 2. If not in cache, fetch from NVD API
        # 3. Extract: cvss_score, cvss_vector, description, published_date
        # 4. Determine severity from CVSS score:
        #    0.0: LOW
        #    0.1-3.9: LOW
        #    4.0-6.9: MEDIUM
        #    7.0-8.9: HIGH
        #    9.0-10.0: CRITICAL
        # 5. Extract affected CPEs
        # 6. Check for patch/update references
        # 7. Update CVE candidate fields
        # 8. Save to cache
        # 9. Return enriched CVE
    
    def enrich_batch(self, cves: List[CVECandidate]) -> List[CVECandidate]:
        """Enrich multiple CVEs with rate limiting"""
        # Batch process with 2 second delay between API calls
        
    def _fetch_from_nvd(self, cve_id: str) -> Optional[dict]:
        """Fetch CVE data from NVD API"""
        # Use requests to call:
        # https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-YYYY-NNNNN
        # Handle rate limiting, timeouts, API errors
        
    def _load_cache(self) -> dict:
        """Load NVD cache from JSON file"""
        
    def _save_cache(self):
        """Save NVD cache to JSON file"""
        
    def _extract_cvss_score(self, nvd_data: dict) -> Tuple[float, str]:
        """Extract CVSS v3 score and vector (fallback to v2)"""
        
    def _check_patch_available(self, nvd_data: dict) -> bool:
        """Check references for patch/update keywords"""
        # Look for "patch", "update", "advisory" in reference URLs/tags
```

### NVD Cache Format (config/nvd_cache.json)

```json
{
  "CVE-2017-5638": {
    "cvss_score": 9.8,
    "cvss_vector": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "severity": "CRITICAL",
    "description": "Apache Struts 2.3.5 through 2.3.31 and 2.5 through 2.5.10 remote code execution via Content-Type header",
    "published_date": "2017-03-06",
    "patch_available": true,
    "affected_cpes": ["cpe:2.3:a:apache:struts:*:*:*:*:*:*:*:*"],
    "references": [
      "https://struts.apache.org/docs/s2-045.html"
    ],
    "fetched_at": "2025-11-21T10:30:00Z"
  }
}
```

## 7. Integration Functions

Create helper functions in `src/parsers/__init__.py`:

```python
def parse_scan_file(file_path: Path, 
                    scan_type: Optional[str] = None) -> List[CVECandidate]:
    """
    Auto-detect scan type and parse file
    
    Args:
        file_path: Path to scan file
        scan_type: Optional override ('nessus' or 'nmap')
    
    Returns:
        List of CVE candidates
    """
    # Auto-detect based on:
    # - File extension (.nessus vs .xml)
    # - XML root element (<NessusClientData_v2> vs <nmaprun>)
    
def enrich_candidates(candidates: List[CVECandidate]) -> List[CVECandidate]:
    """
    Enrich all CVE candidates with NVD data
    
    Uses NVDEnricher with caching
    """
```

## 8. Error Handling

Implement robust error handling for:
- **Invalid XML:** Catch `xml.etree.ElementTree.ParseError`, log error, return empty list
- **Missing files:** Raise `FileNotFoundError` with clear message
- **NVD API failures:** Log warning, continue with un-enriched CVE (don't fail entire batch)
- **Invalid CVE format:** Skip CVE with warning log
- **Network timeouts:** Retry 3 times with exponential backoff

## 9. Testing

### Test Data (tests/fixtures/)

**sample_nessus.xml:** Create a minimal Nessus scan with:
- 1 host: 192.168.79.128
- 2 open ports: 22 (ssh), 8080 (http)
- 1 explicit CVE: CVE-2017-5638
- 1 inferred CVE: CVE-2018-15473 (from SSH version)

**sample_nmap.xml:** Create a minimal Nmap scan with:
- 1 host: 192.168.79.128
- 2 open ports: 80 (http), 445 (smb)
- Service versions: Apache 2.4.29, SMBv1
- NSE script with vulners output

### Test Cases (tests/test_nessus_parser.py)

```python
def test_parse_nessus_file():
    """Test parsing Nessus XML returns CVE candidates"""
    
def test_parse_nessus_extracts_service_version():
    """Test service version extraction"""
    
def test_parse_nessus_handles_invalid_xml():
    """Test graceful handling of malformed XML"""
    
def test_cve_mapper_ssh_service():
    """Test CVE mapping for SSH service"""
    
def test_nvd_enricher_cache_hit():
    """Test NVD enricher uses cache when available"""
    
def test_nvd_enricher_api_call():
    """Test NVD enricher fetches from API on cache miss"""
    # Mock the requests.get call
    
def test_severity_calculation():
    """Test CVSS score to severity mapping"""
```
</requirements>

<implementation>
## Implementation Order

1. **Create CVECandidate model** - Foundation data structure
2. **Implement CVEMapper** - Service-to-CVE heuristics
3. **Implement NessusParser** - XML parsing logic
4. **Implement NmapParser** - XML parsing logic
5. **Implement NVDEnricher** - API integration and caching
6. **Create integration functions** - parse_scan_file, enrich_candidates
7. **Create test fixtures** - Sample XML files
8. **Write tests** - Comprehensive test coverage
9. **Manual testing** - Test with real Nessus/Nmap scans if available

## Code Standards

- Use `xml.etree.ElementTree` for XML parsing (standard library)
- Use `requests` library for NVD API calls
- Implement retry logic with `tenacity` library or manual exponential backoff
- Use `typing` for all function signatures
- Log all parsing steps at INFO level for debugging
- Cache NVD data aggressively to avoid API rate limits (50 requests per 30 seconds)

## Performance Considerations

- **Batch enrichment**: Process CVEs in batches of 10 with rate limiting
- **Cache first**: Always check cache before API calls
- **Async consideration**: For now, use synchronous requests; async can be added in optimization phase
- **Memory**: Limit parsed CVE list to 1000 candidates per scan file
</implementation>

<output>
Create the following files in `/home/jay/Auvap/AUVAP_LLM/`:

- `./src/models/cve_candidate.py` - CVECandidate dataclass
- `./src/parsers/cve_mapper.py` - CVEMapper class
- `./src/parsers/nessus_parser.py` - NessusParser class
- `./src/parsers/nmap_parser.py` - NmapParser class
- `./src/enrichers/nvd_enricher.py` - NVDEnricher class
- `./src/parsers/__init__.py` - Integration helper functions
- `./config/nvd_cache.json` - Empty cache: `{}`
- `./tests/fixtures/sample_nessus.xml` - Sample Nessus scan
- `./tests/fixtures/sample_nmap.xml` - Sample Nmap scan
- `./tests/test_nessus_parser.py` - Nessus parser tests
- `./tests/test_nvd_enricher.py` - NVD enricher tests

Update `requirements.txt` if needed (add `tenacity` for retry logic).
</output>

<verification>
After implementation, verify:

1. **Models work**: `python -c "from src.models.cve_candidate import CVECandidate; cve = CVECandidate('CVE-2017-5638', '192.168.1.1', '80', 'http'); print(cve.get_target_string())"`

2. **CVE Mapper works**: `python -c "from src.parsers.cve_mapper import CVEMapper; mapper = CVEMapper(); cves = mapper.map_service_to_cves('ssh', '7.6'); print(len(cves))"`

3. **Nessus parser works**: `python -c "from src.parsers.nessus_parser import NessusParser; from src.parsers.cve_mapper import CVEMapper; parser = NessusParser(CVEMapper()); cves = parser.parse_file('tests/fixtures/sample_nessus.xml'); print(len(cves))"`

4. **NVD enricher works**: `python -c "from src.enrichers.nvd_enricher import NVDEnricher; from pathlib import Path; enricher = NVDEnricher(Path('config/nvd_cache.json')); print('OK')"`

5. **Integration works**: `python -c "from src.parsers import parse_scan_file; cves = parse_scan_file('tests/fixtures/sample_nessus.xml'); print(f'Parsed {len(cves)} CVEs')"`

6. **Tests pass**: `pytest tests/test_nessus_parser.py tests/test_nvd_enricher.py -v`

7. **Cache persists**: After running enricher, check `config/nvd_cache.json` has entries

If all verifications pass, Phase 2 is complete. The system can now parse scans and enrich CVEs.
</verification>

<success_criteria>
- [ ] CVECandidate dataclass with all required fields
- [ ] CVEMapper with at least 6 service mappings (ssh, http, smb, rdp, ftp, mysql)
- [ ] NessusParser extracts CVEs from sample XML
- [ ] NmapParser extracts CVEs from sample XML
- [ ] NVDEnricher fetches and caches CVE metadata
- [ ] Severity correctly calculated from CVSS scores
- [ ] Integration functions (parse_scan_file, enrich_candidates) work
- [ ] Test fixtures created (sample_nessus.xml, sample_nmap.xml)
- [ ] At least 8 test cases implemented and passing
- [ ] Error handling for invalid XML, missing files, API failures
- [ ] Cache file created and populated after first enrichment
- [ ] Type hints on all functions
- [ ] Logging statements at appropriate levels
</success_criteria>

<notes>
## NVD API Usage

The NVD API has rate limits:
- **Without API key**: 5 requests per 30 seconds
- **With API key**: 50 requests per 30 seconds

Get a free API key at: https://nvd.nist.gov/developers/request-an-api-key

Add to `config/llm_config.json`:
```json
{
  "nvd_api_key": "your-nvd-api-key-here"
}
```

## Sample CVE-Service Mappings

The CVEMapper should prioritize high-impact, commonly exploited CVEs:
- **SSH**: CVE-2018-15473 (user enum), CVE-2016-10009 (privesc)
- **HTTP**: CVE-2017-5638 (Struts), CVE-2021-44228 (Log4j), CVE-2014-6271 (Shellshock)
- **SMB**: CVE-2017-0144 (EternalBlue), CVE-2020-0796 (SMBGhost)
- **RDP**: CVE-2019-0708 (BlueKeep)

## For AI Agent

This phase is data-focused - ensure parsers are robust and handle edge cases. Real-world scans have:
- Missing version strings
- Non-standard service names
- Malformed XML (incomplete scans)
- Duplicate CVE mentions

Test with the sample XMLs first, then test with real scan files if available. The enricher should gracefully degrade if NVD is unavailable (network issues, rate limits).

Caching is critical - without it, large scans will hit rate limits immediately.
</notes>
