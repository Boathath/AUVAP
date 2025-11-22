"""NVD CVE Enricher - Fetches CVE metadata from NVD"""

import json
import logging
import time
from pathlib import Path
from typing import List, Optional, Dict, Tuple
from datetime import datetime

import requests

from src.models.cve_candidate import CVECandidate


class NVDEnricher:
    """Enrich CVE candidates with NVD metadata"""
    
    NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    REQUEST_DELAY = 2.0  # Seconds between API calls (rate limit safety)
    MAX_RETRIES = 3
    RETRY_DELAY = 5  # Seconds
    
    def __init__(self, cache_file: Path, api_key: Optional[str] = None):
        """
        Initialize NVD enricher
        
        Args:
            cache_file: Path to JSON cache file
            api_key: Optional NVD API key (increases rate limit)
        """
        self.cache_file = cache_file
        self.api_key = api_key
        self.logger = logging.getLogger(__name__)
        self.last_request_time = 0
        self.cache = self._load_cache()
    
    def enrich_cve(self, cve: CVECandidate) -> CVECandidate:
        """
        Enrich a single CVE with NVD data
        
        Priority sources:
        1. Local cache (config/nvd_cache.json)
        2. NVD API (if cache miss)
        3. Fallback to minimal data if API unavailable
        """
        cve_id = cve.cve_id
        
        # Check cache first
        if cve_id in self.cache:
            self.logger.debug(f"Cache hit for {cve_id}")
            nvd_data = self.cache[cve_id]
        else:
            # Fetch from NVD API
            self.logger.info(f"Fetching {cve_id} from NVD API")
            nvd_data = self._fetch_from_nvd(cve_id)
            
            if nvd_data:
                # Save to cache
                self.cache[cve_id] = nvd_data
                self._save_cache()
            else:
                # Fallback to minimal data
                self.logger.warning(f"Could not fetch {cve_id} from NVD, using defaults")
                return cve
        
        # Enrich CVE with NVD data
        cve.cvss_score = nvd_data.get('cvss_score')
        cve.cvss_vector = nvd_data.get('cvss_vector')
        cve.severity = nvd_data.get('severity')
        cve.description = nvd_data.get('description')
        cve.published_date = nvd_data.get('published_date')
        cve.patch_available = nvd_data.get('patch_available')
        cve.affected_cpes = nvd_data.get('affected_cpes', [])
        cve.references = nvd_data.get('references', [])
        
        return cve
    
    def enrich_batch(self, cves: List[CVECandidate]) -> List[CVECandidate]:
        """Enrich multiple CVEs with rate limiting"""
        enriched = []
        
        for i, cve in enumerate(cves):
            try:
                enriched_cve = self.enrich_cve(cve)
                enriched.append(enriched_cve)
                
                # Rate limiting between API calls
                if i < len(cves) - 1:
                    time.sleep(0.1)  # Small delay between enrichments
            except Exception as e:
                self.logger.error(f"Error enriching {cve.cve_id}: {e}", exc_info=True)
                enriched.append(cve)  # Add un-enriched CVE
        
        self.logger.info(f"Enriched {len(enriched)} CVEs")
        return enriched
    
    def _fetch_from_nvd(self, cve_id: str) -> Optional[Dict]:
        """Fetch CVE data from NVD API with retry logic"""
        for attempt in range(self.MAX_RETRIES):
            try:
                # Rate limiting
                elapsed = time.time() - self.last_request_time
                if elapsed < self.REQUEST_DELAY:
                    time.sleep(self.REQUEST_DELAY - elapsed)
                
                # Build request
                url = f"{self.NVD_API_BASE}"
                params = {'cveId': cve_id}
                headers = {}
                
                if self.api_key:
                    headers['apiKey'] = self.api_key
                
                # Make request
                self.logger.debug(f"API request for {cve_id} (attempt {attempt + 1})")
                response = requests.get(
                    url, 
                    params=params, 
                    headers=headers,
                    timeout=30
                )
                self.last_request_time = time.time()
                
                if response.status_code == 200:
                    data = response.json()
                    return self._parse_nvd_response(data, cve_id)
                elif response.status_code == 404:
                    self.logger.warning(f"CVE {cve_id} not found in NVD")
                    return None
                elif response.status_code == 403:
                    self.logger.error(f"NVD API access forbidden (rate limit?)")
                    if attempt < self.MAX_RETRIES - 1:
                        time.sleep(self.RETRY_DELAY * (attempt + 1))
                        continue
                    return None
                else:
                    self.logger.error(f"NVD API error: {response.status_code}")
                    if attempt < self.MAX_RETRIES - 1:
                        time.sleep(self.RETRY_DELAY)
                        continue
                    return None
                    
            except requests.Timeout:
                self.logger.warning(f"NVD API timeout for {cve_id}")
                if attempt < self.MAX_RETRIES - 1:
                    time.sleep(self.RETRY_DELAY)
                    continue
                return None
            except Exception as e:
                self.logger.error(f"Error fetching {cve_id}: {e}", exc_info=True)
                if attempt < self.MAX_RETRIES - 1:
                    time.sleep(self.RETRY_DELAY)
                    continue
                return None
        
        return None
    
    def _parse_nvd_response(self, data: Dict, cve_id: str) -> Dict:
        """Parse NVD API response and extract relevant data"""
        try:
            vulnerabilities = data.get('vulnerabilities', [])
            if not vulnerabilities:
                self.logger.warning(f"No vulnerability data for {cve_id}")
                return {}
            
            cve_item = vulnerabilities[0].get('cve', {})
            
            # Extract CVSS score and vector
            cvss_score, cvss_vector = self._extract_cvss_score(cve_item)
            
            # Determine severity from CVSS score
            severity = self._calculate_severity(cvss_score) if cvss_score else 'UNKNOWN'
            
            # Extract description
            description = self._extract_description(cve_item)
            
            # Extract published date
            published_date = cve_item.get('published', '')
            if published_date:
                # Format: 2017-03-06T07:59:00.767
                try:
                    dt = datetime.fromisoformat(published_date.replace('Z', '+00:00'))
                    published_date = dt.strftime('%Y-%m-%d')
                except:
                    pass
            
            # Extract CPEs
            affected_cpes = self._extract_cpes(cve_item)
            
            # Extract references
            references = self._extract_references(cve_item)
            
            # Check for patch availability
            patch_available = self._check_patch_available(references)
            
            result = {
                'cvss_score': cvss_score,
                'cvss_vector': cvss_vector,
                'severity': severity,
                'description': description,
                'published_date': published_date,
                'patch_available': patch_available,
                'affected_cpes': affected_cpes,
                'references': references,
                'fetched_at': datetime.now().isoformat() + 'Z',
            }
            
            return result
            
        except Exception as e:
            self.logger.error(f"Error parsing NVD response for {cve_id}: {e}", exc_info=True)
            return {}
    
    def _extract_cvss_score(self, cve_item: Dict) -> Tuple[Optional[float], Optional[str]]:
        """Extract CVSS v3 score and vector (fallback to v2)"""
        metrics = cve_item.get('metrics', {})
        
        # Try CVSS v3.1
        cvss_v31 = metrics.get('cvssMetricV31', [])
        if cvss_v31:
            cvss_data = cvss_v31[0].get('cvssData', {})
            score = cvss_data.get('baseScore')
            vector = cvss_data.get('vectorString')
            return score, vector
        
        # Try CVSS v3.0
        cvss_v30 = metrics.get('cvssMetricV30', [])
        if cvss_v30:
            cvss_data = cvss_v30[0].get('cvssData', {})
            score = cvss_data.get('baseScore')
            vector = cvss_data.get('vectorString')
            return score, vector
        
        # Fallback to CVSS v2
        cvss_v2 = metrics.get('cvssMetricV2', [])
        if cvss_v2:
            cvss_data = cvss_v2[0].get('cvssData', {})
            score = cvss_data.get('baseScore')
            vector = cvss_data.get('vectorString')
            return score, vector
        
        return None, None
    
    def _calculate_severity(self, cvss_score: float) -> str:
        """Calculate severity from CVSS score"""
        if cvss_score == 0.0:
            return 'LOW'
        elif cvss_score < 4.0:
            return 'LOW'
        elif cvss_score < 7.0:
            return 'MEDIUM'
        elif cvss_score < 9.0:
            return 'HIGH'
        else:
            return 'CRITICAL'
    
    def _extract_description(self, cve_item: Dict) -> str:
        """Extract CVE description"""
        descriptions = cve_item.get('descriptions', [])
        for desc in descriptions:
            if desc.get('lang') == 'en':
                return desc.get('value', '')
        
        # Fallback to first description
        if descriptions:
            return descriptions[0].get('value', '')
        
        return ''
    
    def _extract_cpes(self, cve_item: Dict) -> List[str]:
        """Extract affected CPE strings"""
        cpes = []
        configurations = cve_item.get('configurations', [])
        
        for config in configurations:
            nodes = config.get('nodes', [])
            for node in nodes:
                cpe_matches = node.get('cpeMatch', [])
                for match in cpe_matches:
                    cpe = match.get('criteria')
                    if cpe and cpe not in cpes:
                        cpes.append(cpe)
        
        return cpes[:10]  # Limit to 10 CPEs
    
    def _extract_references(self, cve_item: Dict) -> List[str]:
        """Extract reference URLs"""
        refs = []
        references = cve_item.get('references', [])
        
        for ref in references:
            url = ref.get('url')
            if url and url not in refs:
                refs.append(url)
        
        return refs[:10]  # Limit to 10 references
    
    def _check_patch_available(self, references: List[str]) -> bool:
        """Check references for patch/update keywords"""
        patch_keywords = [
            'patch', 'update', 'advisory', 'fix', 'security',
            'bulletin', 'upgrade', 'mitigation'
        ]
        
        for ref in references:
            ref_lower = ref.lower()
            if any(keyword in ref_lower for keyword in patch_keywords):
                return True
        
        return False
    
    def _load_cache(self) -> Dict:
        """Load NVD cache from JSON file"""
        if not self.cache_file.exists():
            self.logger.info(f"Cache file not found, creating new cache")
            return {}
        
        try:
            with open(self.cache_file, 'r') as f:
                cache = json.load(f)
            self.logger.info(f"Loaded {len(cache)} entries from cache")
            return cache
        except Exception as e:
            self.logger.error(f"Error loading cache: {e}")
            return {}
    
    def _save_cache(self):
        """Save NVD cache to JSON file"""
        try:
            # Ensure parent directory exists
            self.cache_file.parent.mkdir(parents=True, exist_ok=True)
            
            with open(self.cache_file, 'w') as f:
                json.dump(self.cache, f, indent=2)
            self.logger.debug(f"Saved cache with {len(self.cache)} entries")
        except Exception as e:
            self.logger.error(f"Error saving cache: {e}")
