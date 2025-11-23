"""NVD CVE Enricher - Fetches CVE metadata from NVD"""

import json
import logging
import random
import time
from pathlib import Path
from typing import List, Optional, Dict, Tuple
from datetime import datetime

import requests

from src.models.cve_candidate import CVECandidate


class NVDEnricher:
    """Enrich CVE candidates with NVD metadata"""

    NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    # Rate limits: 5 requests/30s without API key, 50 requests/30s with API key
    REQUEST_DELAY_NO_KEY = 3.0  # 30s / 5 requests = 6s minimum
    REQUEST_DELAY_WITH_KEY = 0.6  # 30s / 50 requests = 0.6s minimum
    MAX_RETRIES = 3
    INITIAL_RETRY_DELAY = 1.0  # Base delay for exponential backoff
    MAX_RETRY_DELAY = 60.0  # Maximum retry delay

    def __init__(
        self, cache_file: Optional[Path] = None, api_key: Optional[str] = None
    ):
        """
        Initialize NVD enricher

        Args:
            cache_file: Path to JSON cache file
            api_key: Optional NVD API key (increases rate limit)
        """
        self.cache_file = cache_file or Path("config/nvd_cache.json")
        self.api_key = api_key
        self.logger = logging.getLogger(__name__)
        self.last_request_time: float = 0
        self.cache = self._load_cache()

        # Set appropriate request delay based on API key presence
        self.request_delay = (
            self.REQUEST_DELAY_WITH_KEY if api_key else self.REQUEST_DELAY_NO_KEY
        )
        key_status = "with" if api_key else "without"
        self.logger.info(
            f"Using {self.request_delay}s delay between requests ({key_status} API key)"
        )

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
                self.logger.warning(
                    f"Could not fetch {cve_id} from NVD, using defaults"
                )
                return cve

        # Enrich CVE with NVD data
        cve.cvss_score = nvd_data.get("cvss_score")
        cve.cvss_vector = nvd_data.get("cvss_vector")
        cve.severity = nvd_data.get("severity")
        cve.description = nvd_data.get("description")
        cve.published_date = nvd_data.get("published_date")
        cve.patch_available = nvd_data.get("patch_available")
        cve.affected_cpes = nvd_data.get("affected_cpes", [])
        cve.references = nvd_data.get("references", [])

        return cve

    def enrich_batch(self, cves: List[CVECandidate]) -> List[CVECandidate]:
        """Enrich multiple CVEs with rate limiting handled by _fetch_from_nvd"""
        enriched = []

        for i, cve in enumerate(cves):
            try:
                enriched_cve = self.enrich_cve(cve)
                enriched.append(enriched_cve)
            except Exception as e:
                self.logger.error(f"Error enriching {cve.cve_id}: {e}", exc_info=True)
                enriched.append(cve)  # Add un-enriched CVE

        self.logger.info(f"Enriched {len(enriched)} CVEs")
        return enriched

    def fetch_batch_by_cve_ids(self, cve_ids: List[str]) -> Dict[str, Optional[Dict]]:
        """
        Fetch multiple CVEs using NVD API's batch capability with multiple CVE IDs

        Args:
            cve_ids: List of CVE IDs to fetch

        Returns:
            Dictionary mapping CVE ID to NVD data
        """
        self.logger.info(f"Fetching batch of {len(cve_ids)} CVEs via API")
        results = {}

        try:
            # Separate cached and uncached CVEs
            uncached_ids = [cve_id for cve_id in cve_ids if cve_id not in self.cache]
            
            # Add cached results immediately
            for cve_id in cve_ids:
                if cve_id in self.cache:
                    self.logger.debug(f"Using cached data for {cve_id}")
                    results[cve_id] = self.cache[cve_id]

            if uncached_ids:
                # NVD API supports multiple cveId parameters in a single request
                # Process in chunks to avoid URL length limits and API limits
                chunk_size = 20  # Conservative chunk size
                for i in range(0, len(uncached_ids), chunk_size):
                    chunk = uncached_ids[i:i + chunk_size]
                    self.logger.debug(f"Fetching chunk of {len(chunk)} CVEs")
                    
                    chunk_results = self._fetch_cve_batch(chunk)
                    results.update(chunk_results)
                    
                    # Cache the results
                    for cve_id, nvd_data in chunk_results.items():
                        if nvd_data:
                            self.cache[cve_id] = nvd_data
                    
                    # Save cache after each chunk
                    self._save_cache()

        except Exception as e:
            self.logger.error(f"Error in batch fetch: {e}", exc_info=True)

        self.logger.info(
            f"Batch fetch completed: {len(results)}/{len(cve_ids)} CVEs fetched"
        )
        return results

    def enrich_batch_smart(self, cves: List[CVECandidate]) -> List[CVECandidate]:
        """
        Smart batching that separates cached vs uncached CVEs, then batch fetches

        Args:
            cves: List of CVE candidates to enrich

        Returns:
            List of enriched CVE candidates
        """
        self.logger.info(f"Smart batch enriching {len(cves)} CVEs")

        # Separate cached and uncached CVEs
        cached_cves = []
        uncached_cves = []
        uncached_cve_ids = []

        for cve in cves:
            if cve.cve_id in self.cache:
                cached_cves.append(cve)
            else:
                uncached_cves.append(cve)
                uncached_cve_ids.append(cve.cve_id)

        self.logger.info(
            f"Found {len(cached_cves)} cached, {len(uncached_cves)} uncached CVEs"
        )

        # Enrich cached CVEs
        enriched_cves = []
        for cve in cached_cves:
            try:
                nvd_data = self.cache[cve.cve_id]
                enriched_cve = self._apply_nvd_data(cve, nvd_data)
                enriched_cves.append(enriched_cve)
            except Exception as e:
                self.logger.error(f"Error applying cached data for {cve.cve_id}: {e}")
                enriched_cves.append(cve)

        # Batch fetch uncached CVEs
        if uncached_cve_ids:
            batch_results = self.fetch_batch_by_cve_ids(uncached_cve_ids)

            # Apply fetched data to uncached CVEs
            for cve in uncached_cves:
                if cve.cve_id in batch_results:
                    nvd_data = batch_results[cve.cve_id]
                    if nvd_data:  # Only apply if we got valid data
                        try:
                            enriched_cve = self._apply_nvd_data(cve, nvd_data)
                            enriched_cves.append(enriched_cve)
                        except Exception as e:
                            self.logger.error(
                                f"Error applying fetched data for {cve.cve_id}: {e}"
                            )
                            enriched_cves.append(cve)
                    else:
                        self.logger.warning(f"No data found for {cve.cve_id}")
                        enriched_cves.append(cve)
                else:
                    self.logger.warning(f"No data fetched for {cve.cve_id}")
                    enriched_cves.append(cve)

        self.logger.info(
            f"Smart batch enrichment completed: {len(enriched_cves)} CVEs processed"
        )
        return enriched_cves

    def _apply_nvd_data(self, cve: CVECandidate, nvd_data: Dict) -> CVECandidate:
        """
        Helper method to apply NVD data to a CVE

        Args:
            cve: CVE candidate to enrich
            nvd_data: NVD data dictionary

        Returns:
            Enriched CVE candidate
        """
        try:
            cve.cvss_score = nvd_data.get("cvss_score")
            cve.cvss_vector = nvd_data.get("cvss_vector")
            cve.severity = nvd_data.get("severity")
            cve.description = nvd_data.get("description")
            cve.published_date = nvd_data.get("published_date")
            cve.patch_available = nvd_data.get("patch_available")
            cve.affected_cpes = nvd_data.get("affected_cpes", [])
            cve.references = nvd_data.get("references", [])

            self.logger.debug(f"Applied NVD data to {cve.cve_id}")

        except Exception as e:
            self.logger.error(f"Error applying NVD data to {cve.cve_id}: {e}")

        return cve

    def _fetch_from_nvd(self, cve_id: str) -> Optional[Dict]:
        """Fetch CVE data from NVD API with retry logic and proper rate limiting"""
        for attempt in range(self.MAX_RETRIES):
            try:
                # Rate limiting - ensure minimum delay between requests
                elapsed = time.time() - self.last_request_time
                if elapsed < self.request_delay:
                    sleep_time = self.request_delay - elapsed
                    self.logger.debug(
                        f"Rate limiting: sleeping {sleep_time:.2f}s before request"
                    )
                    time.sleep(sleep_time)

                # Build request
                url = f"{self.NVD_API_BASE}"
                params = {"cveId": cve_id}
                headers = {}

                if self.api_key:
                    headers["apiKey"] = self.api_key

                # Make request
                self.logger.debug(f"API request for {cve_id} (attempt {attempt + 1})")
                response = requests.get(url, params=params, headers=headers, timeout=30)
                self.last_request_time = time.time()

                if response.status_code == 200:
                    data = response.json()
                    return self._parse_nvd_response(data, cve_id)
                elif response.status_code == 404:
                    self.logger.warning(f"CVE {cve_id} not found in NVD")
                    return None
                elif response.status_code in (403, 429):
                    # Handle both forbidden and rate limit exceeded
                    if response.status_code == 429:
                        self.logger.warning(f"NVD API rate limit exceeded for {cve_id}")
                    else:
                        self.logger.warning(
                            f"NVD API access forbidden for {cve_id} (likely rate limit)"
                        )

                    if attempt < self.MAX_RETRIES - 1:
                        # Exponential backoff with jitter
                        backoff_delay = min(
                            self.INITIAL_RETRY_DELAY * (2**attempt)
                            + random.uniform(0, 1),  # Add jitter
                            self.MAX_RETRY_DELAY,
                        )
                        self.logger.info(
                            f"Retrying in {backoff_delay:.2f}s (attempt {attempt + 2})"
                        )
                        time.sleep(backoff_delay)
                        continue
                    else:
                        self.logger.error(
                            f"Max retries exceeded for {cve_id} due to rate limiting"
                        )
                        return None
                else:
                    self.logger.error(
                        f"NVD API error for {cve_id}: {response.status_code} - {response.text}"
                    )
                    if attempt < self.MAX_RETRIES - 1:
                        backoff_delay = min(
                            self.INITIAL_RETRY_DELAY * (2**attempt),
                            self.MAX_RETRY_DELAY,
                        )
                        self.logger.info(
                            f"Retrying in {backoff_delay:.2f}s (attempt {attempt + 2})"
                        )
                        time.sleep(backoff_delay)
                        continue
                    return None

            except requests.Timeout:
                self.logger.warning(f"NVD API timeout for {cve_id}")
                if attempt < self.MAX_RETRIES - 1:
                    backoff_delay = min(
                        self.INITIAL_RETRY_DELAY * (2**attempt), self.MAX_RETRY_DELAY
                    )
                    self.logger.info(
                        f"Retrying in {backoff_delay:.2f}s (attempt {attempt + 2})"
                    )
                    time.sleep(backoff_delay)
                    continue
                return None
            except Exception as e:
                self.logger.error(f"Error fetching {cve_id}: {e}", exc_info=True)
                if attempt < self.MAX_RETRIES - 1:
                    backoff_delay = min(
                        self.INITIAL_RETRY_DELAY * (2**attempt), self.MAX_RETRY_DELAY
                    )
                    self.logger.info(
                        f"Retrying in {backoff_delay:.2f}s (attempt {attempt + 2})"
                    )
                    time.sleep(backoff_delay)
                    continue
                return None

        return None

    def _fetch_cve_batch(self, cve_ids: List[str]) -> Dict[str, Optional[Dict]]:
        """
        Fetch multiple CVEs efficiently by making individual requests but optimizing
        cache operations and error handling. NVD API doesn't support true batch requests.

        Args:
            cve_ids: List of CVE IDs to fetch

        Returns:
            Dictionary mapping CVE ID to NVD data
        """
        results = {}
        
        for cve_id in cve_ids:
            try:
                self.logger.debug(f"Fetching {cve_id} in batch")
                nvd_data = self._fetch_from_nvd(cve_id)
                results[cve_id] = nvd_data
            except Exception as e:
                self.logger.error(f"Error fetching {cve_id} in batch: {e}")
                results[cve_id] = None
        
        return results

    def _parse_nvd_response(self, data: Dict, cve_id: str) -> Dict:
        """Parse NVD API response and extract relevant data"""
        try:
            vulnerabilities = data.get("vulnerabilities", [])
            if not vulnerabilities:
                self.logger.warning(f"No vulnerability data for {cve_id}")
                return {}

            cve_item = vulnerabilities[0].get("cve", {})

            # Extract CVSS score and vector
            cvss_score, cvss_vector = self._extract_cvss_score(cve_item)

            # Determine severity from CVSS score
            severity = self._calculate_severity(cvss_score) if cvss_score else "UNKNOWN"

            # Extract description
            description = self._extract_description(cve_item)

            # Extract published date
            published_date = cve_item.get("published", "")
            if published_date:
                # Format: 2017-03-06T07:59:00.767
                try:
                    dt = datetime.fromisoformat(published_date.replace("Z", "+00:00"))
                    published_date = dt.strftime("%Y-%m-%d")
                except Exception:
                    pass

            # Extract CPEs
            affected_cpes = self._extract_cpes(cve_item)

            # Extract references
            references = self._extract_references(cve_item)

            # Check for patch availability
            patch_available = self._check_patch_available(references)

            result = {
                "cvss_score": cvss_score,
                "cvss_vector": cvss_vector,
                "severity": severity,
                "description": description,
                "published_date": published_date,
                "patch_available": patch_available,
                "affected_cpes": affected_cpes,
                "references": references,
                "fetched_at": datetime.now().isoformat() + "Z",
            }

            return result

        except Exception as e:
            self.logger.error(
                f"Error parsing NVD response for {cve_id}: {e}", exc_info=True
            )
            return {}

    def _extract_cvss_score(
        self, cve_item: Dict
    ) -> Tuple[Optional[float], Optional[str]]:
        """Extract CVSS v3 score and vector (fallback to v2)"""
        metrics = cve_item.get("metrics", {})

        # Try CVSS v3.1
        cvss_v31 = metrics.get("cvssMetricV31", [])
        if cvss_v31:
            cvss_data = cvss_v31[0].get("cvssData", {})
            score = cvss_data.get("baseScore")
            vector = cvss_data.get("vectorString")
            return score, vector

        # Try CVSS v3.0
        cvss_v30 = metrics.get("cvssMetricV30", [])
        if cvss_v30:
            cvss_data = cvss_v30[0].get("cvssData", {})
            score = cvss_data.get("baseScore")
            vector = cvss_data.get("vectorString")
            return score, vector

        # Fallback to CVSS v2
        cvss_v2 = metrics.get("cvssMetricV2", [])
        if cvss_v2:
            cvss_data = cvss_v2[0].get("cvssData", {})
            score = cvss_data.get("baseScore")
            vector = cvss_data.get("vectorString")
            return score, vector

        return None, None

    def _calculate_severity(self, cvss_score: float) -> str:
        """Calculate severity from CVSS score"""
        if cvss_score == 0.0:
            return "LOW"
        elif cvss_score < 4.0:
            return "LOW"
        elif cvss_score < 7.0:
            return "MEDIUM"
        elif cvss_score < 9.0:
            return "HIGH"
        else:
            return "CRITICAL"

    def _extract_description(self, cve_item: Dict) -> str:
        """Extract CVE description"""
        descriptions = cve_item.get("descriptions", [])
        for desc in descriptions:
            if desc.get("lang") == "en":
                return desc.get("value", "")

        # Fallback to first description
        if descriptions:
            return descriptions[0].get("value", "")

        return ""

    def _extract_cpes(self, cve_item: Dict) -> List[str]:
        """Extract affected CPE strings"""
        cpes = []
        configurations = cve_item.get("configurations", [])

        for config in configurations:
            nodes = config.get("nodes", [])
            for node in nodes:
                cpe_matches = node.get("cpeMatch", [])
                for match in cpe_matches:
                    cpe = match.get("criteria")
                    if cpe and cpe not in cpes:
                        cpes.append(cpe)

        return cpes[:10]  # Limit to 10 CPEs

    def _extract_references(self, cve_item: Dict) -> List[str]:
        """Extract reference URLs"""
        refs = []
        references = cve_item.get("references", [])

        for ref in references:
            url = ref.get("url")
            if url and url not in refs:
                refs.append(url)

        return refs[:10]  # Limit to 10 references

    def _check_patch_available(self, references: List[str]) -> bool:
        """Check references for patch/update keywords"""
        patch_keywords = [
            "patch",
            "update",
            "advisory",
            "fix",
            "security",
            "bulletin",
            "upgrade",
            "mitigation",
        ]

        for ref in references:
            ref_lower = ref.lower()
            if any(keyword in ref_lower for keyword in patch_keywords):
                return True

        return False

    def _load_cache(self) -> Dict:
        """Load NVD cache from JSON file"""
        if not self.cache_file.exists():
            self.logger.info("Cache file not found, creating new cache")
            return {}

        try:
            with open(self.cache_file, "r") as f:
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

            with open(self.cache_file, "w") as f:
                json.dump(self.cache, f, indent=2)
            self.logger.debug(f"Saved cache with {len(self.cache)} entries")
        except Exception as e:
            self.logger.error(f"Error saving cache: {e}")
