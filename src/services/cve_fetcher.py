"""
CVE Fetcher for VulnIntel Agent
Handles fetching CVE data from NVD and MITRE APIs
"""

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
import httpx
import time

from ..core.config import (
    NVD_API_BASE_URL,
    MITRE_API_BASE_URL,
    REQUEST_TIMEOUT,
    MAX_RETRIES,
    RETRY_DELAY,
)

logger = logging.getLogger(__name__)

class CVEFetcher:
    """
    Enhanced CVE fetcher with async operations, rate limiting, and intelligent caching
    """
    
    def __init__(self, db: Optional["Database"] = None):
        """Create CVEFetcher.

        Parameters
        ----------
        db : Database | None
            Optional database instance used for checking if a CVE (with details)
            already exists. When provided, the fetcher will reuse the existing
            record instead of fetching details from MITRE again. This helps to
            reduce unnecessary API calls and improves performance.
        """
        # NOTE: use forward reference for Database to avoid circular import at
        # runtime; type hints are only evalued by IDEs / linters.
        self.db = db

        self.session: Optional[httpx.AsyncClient] = None
        self.rate_limit_delay = 2.0  # Seconds between requests to avoid rate limiting
        self.last_request_time = 0
        self.cache = {}  # Simple in-memory cache
        self.cache_ttl = 3600  # 1 hour cache TTL
        self.nvd_api_url = NVD_API_BASE_URL.rstrip("/")
        self.mitre_api_url = MITRE_API_BASE_URL.rstrip("/")
        
    async def close(self) -> None:
        """Close the underlying HTTP session and release resources."""
        if self.session:
            await self.session.aclose()
            self.session = None
            logger.debug("CVEFetcher HTTP session closed")

    async def _rate_limit(self):
        """Implement rate limiting to respect API limits"""
        current_time = time.time()
        elapsed = current_time - self.last_request_time
        if elapsed < self.rate_limit_delay:
            await asyncio.sleep(self.rate_limit_delay - elapsed)
        self.last_request_time = time.time()
    
    async def _make_request(
        self,
        url: str,
        headers: Dict = None,
        params: Dict = None,
        timeout: Optional[float] = None,
    ) -> Optional[Dict]:
        """
        Make HTTP request with retry logic and error handling
        """
        if not self.session:
            self.session = httpx.AsyncClient(timeout=httpx.Timeout(REQUEST_TIMEOUT))
        
        # Apply rate limiting
        await self._rate_limit()
        
        for attempt in range(MAX_RETRIES):
            try:
                logger.debug(f"Making request to {url} (attempt {attempt + 1})")
                
                response = await self.session.get(
                    url,
                    headers=headers,
                    params=params,
                    timeout=timeout or REQUEST_TIMEOUT,
                )
                
                if response.status_code == 200:
                    return response.json()
                elif response.status_code == 429:  # Rate limited
                    wait_time = RETRY_DELAY * (2 ** attempt)
                    logger.warning(f"Rate limited, waiting {wait_time} seconds")
                    await asyncio.sleep(wait_time)
                elif response.status_code == 403:
                    logger.error("API key invalid or access forbidden")
                    return None
                else:
                    logger.warning(f"HTTP {response.status_code}: {response.text}")
                    
            except httpx.TimeoutException:
                logger.warning(f"Request timeout (attempt {attempt + 1})")
            except Exception as e:
                logger.error(f"Request failed: {e}")
            
            if attempt < MAX_RETRIES - 1:
                await asyncio.sleep(RETRY_DELAY * (attempt + 1))
        
        logger.error(f"Failed to fetch data from {url} after {MAX_RETRIES} attempts")
        return None
    
    async def validate_api_connections(self) -> Dict[str, Any]:
        """Validate connections to CVE APIs and return structured health data."""
        logger.info("🔍 Validating API connections...")
        
        nvd_valid = await self.check_nvd_connection()
        mitre_valid = await self.check_mitre_connection()
        
        if nvd_valid and mitre_valid:
            status = "healthy"
            logger.info("✅ NVD and MITRE API connections validated successfully")
        elif nvd_valid:
            status = "degraded"
            logger.warning("⚠️ MITRE API connection failed, but NVD is sufficient for operations")
        else:
            status = "unhealthy"
            logger.error("❌ NVD API validation failed")

        return {
            "status": status,
            "nvd_reachable": nvd_valid,
            "mitre_reachable": mitre_valid,
            "last_check": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
    
    async def check_nvd_connection(self) -> bool:
        """Check NVD API connection"""
        try:
            response = await self._make_request(
                self.nvd_api_url,
                params={"resultsPerPage": 1},
                timeout=5.0,
            )
            return response is not None
        except Exception:
            return False
    
    async def check_mitre_connection(self) -> bool:
        """Check MITRE API connection using a per-CVE endpoint.

        The base listing endpoint (``/api/cve``) requires a ``CVE-API-ORG``
        header which we don't send, but the per-CVE detail endpoint works
        without it.  We test against a well-known CVE to verify connectivity.
        """
        try:
            response = await self._make_request(
                f"{self.mitre_api_url}/CVE-2019-1010218", timeout=5.0
            )
            return response is not None
        except Exception:
            return False
    
    async def fetch_latest_cves(self, start_date: str = None, end_date: str = None) -> List[Dict]:
        """Fetch latest CVEs from NVD API with severity, then enrich with MITRE details"""
        cves = []
        
        # Default to last 7 days if no dates provided
        if not start_date or not end_date:
            end_time = datetime.now(timezone.utc)
            start_time = end_time - timedelta(days=7)
            start_date = start_time.strftime("%Y-%m-%dT%H:%M:%S.000")
            end_date = end_time.strftime("%Y-%m-%dT%H:%M:%S.000")
        
        logger.info(f"🔍 Fetching CVEs from NVD between {start_date} and {end_date}")
        
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                start_index = 0
                results_per_page = 2000  # Use NVD maximum per page
                total_results = None
                
                while True:
                    # Use lastModStartDate/lastModEndDate like the Java version
                    url = f"{self.nvd_api_url}?lastModStartDate={start_date}&lastModEndDate={end_date}&resultsPerPage={results_per_page}&startIndex={start_index}"
                    
                    await self._rate_limit()  # Respect rate limits
                    response = await client.get(url)
                    
                    if response.status_code != 200:
                        logger.error(f"Failed to fetch CVEs: {response.status_code}")
                        break
                    
                    data = response.json()
                    vulnerabilities = data.get("vulnerabilities", [])
                    
                    # Get total results count from first request
                    if total_results is None:
                        total_results = data.get("totalResults", 0)
                        logger.info(f"📊 Total CVEs available for period: {total_results}")
                    
                    if not vulnerabilities:
                        break
                    
                    # Process each CVE from NVD and enrich with MITRE data
                    for vuln in vulnerabilities:
                        # --------------------------------------------------
                        # STEP 0: Check if this CVE (with full details) is
                        # already present in the database. If so, reuse it
                        # directly to avoid an extra round-trip to the MITRE
                        # API. This dramatically reduces the number of
                        # external requests when the agent is restarted or
                        # overlap occurs between fetch windows.
                        # --------------------------------------------------
                        cve_data = vuln.get("cve", {})
                        cve_id = cve_data.get("id", "")
                        
                        if self.db:
                            try:
                                existing_cve = await self.db.get_cve(cve_id)
                                # Treat record as usable if we have a non-empty
                                # description (acts as a proxy that details were
                                # already enriched).
                                if existing_cve and existing_cve.get("description"):
                                    cves.append(existing_cve)
                                    logger.debug(f"🔄 Reused cached CVE {cve_id} from DB")
                                    continue
                            except Exception as cache_err:
                                logger.debug(f"Cache lookup failed for {cve_id}: {cache_err}")
                        
                        # Extract severity and CVSS score from NVD
                        severity = "unknown"
                        cvss_score = 0.0
                        metrics = cve_data.get("metrics", {})
                        if "cvssMetricV31" in metrics and metrics["cvssMetricV31"]:
                            cvss_data = metrics["cvssMetricV31"][0]["cvssData"]
                            cvss_score = cvss_data.get("baseScore", 0.0)
                            severity = cvss_data.get("baseSeverity", "unknown").lower()
                        elif "cvssMetricV30" in metrics and metrics["cvssMetricV30"]:
                            cvss_data = metrics["cvssMetricV30"][0]["cvssData"]
                            cvss_score = cvss_data.get("baseScore", 0.0)
                            severity = cvss_data.get("baseSeverity", "unknown").lower()
                        elif "cvssMetricV2" in metrics and metrics["cvssMetricV2"]:
                            cvss_data = metrics["cvssMetricV2"][0]["cvssData"]
                            cvss_score = cvss_data.get("baseScore", 0.0)
                            severity = self._cvss2_to_severity(cvss_data.get("baseScore", 0.0))
                        
                        # Fetch detailed CVE info from MITRE API
                        try:
                            mitre_details = await self.fetch_cve_details_from_mitre(cve_id)
                            if mitre_details:
                                # Combine NVD severity/score with MITRE details
                                cve_info = self._merge_nvd_mitre_data(cve_data, mitre_details, severity, cvss_score)
                                cves.append(cve_info)
                                logger.debug(f"✅ Enhanced CVE {cve_id} with MITRE details")
                            else:
                                # Fallback to NVD-only data if MITRE fails
                                cve_info = self._create_nvd_only_cve(cve_data, severity, cvss_score)
                                cves.append(cve_info)
                                logger.debug(f"⚠️ Using NVD-only data for CVE {cve_id}")
                        except Exception as e:
                            logger.warning(f"⚠️ Error fetching MITRE details for {cve_id}: {e}")
                            # Fallback to NVD-only data
                            cve_info = self._create_nvd_only_cve(cve_data, severity, cvss_score)
                            cves.append(cve_info)
                    
                    logger.info(f"📥 Fetched {len(vulnerabilities)} CVEs (batch {start_index // results_per_page + 1}, total so far: {len(cves)})")
                    
                    # Check if we've retrieved all results
                    start_index += len(vulnerabilities)
                    if start_index >= total_results or len(vulnerabilities) < results_per_page:
                        break
                
                logger.info(f"🎉 Successfully fetched and enhanced {len(cves)} total CVEs (NVD + MITRE)")
                
        except Exception as e:
            logger.error(f"❌ Error fetching CVEs: {e}")
        
        return cves
    
    async def fetch_cve_by_id(self, cve_id: str) -> Optional[Dict]:
        """Fetch specific CVE by ID"""
        try:
            data = await self._make_request(
                self.nvd_api_url,
                params={"cveId": cve_id},
                timeout=15.0,
            )
            if not data:
                return None

            vulnerabilities = data.get("vulnerabilities", [])
            if not vulnerabilities:
                return None

            cve_data = vulnerabilities[0].get("cve", {})
            return {
                "cve_id": cve_id,
                "description": self._extract_description(cve_data),
                "published_date": cve_data.get("published", ""),
                "last_modified": cve_data.get("lastModified", ""),
                "severity": self._extract_severity(cve_data),
                "cvss_score": self._extract_cvss_score(cve_data),
                "affected_products": self._extract_affected_products(cve_data),
                "references": self._extract_references(cve_data),
            }
        except Exception as e:
            logger.error(f"❌ Error fetching CVE {cve_id}: {e}")
            return None
    
    async def fetch_cve_details_from_mitre(self, cve_id: str) -> Optional[Dict]:
        """Fetch detailed CVE information from MITRE API using CVE ID"""
        try:
            return await self._make_request(
                f"{self.mitre_api_url}/{cve_id}",
                timeout=15.0,
            )
        except Exception as e:
            logger.debug(f"Error fetching MITRE details for {cve_id}: {e}")
            return None
    
    def _merge_nvd_mitre_data(self, nvd_data: Dict, mitre_data: Dict, severity: str, cvss_score: float) -> Dict:
        """Merge NVD and MITRE data following the Java pattern"""
        try:
            # Extract basic info from NVD
            cve_id = nvd_data.get("id", "")
            published_date = nvd_data.get("published", "")
            last_modified = nvd_data.get("lastModified", "")
            
            # Extract detailed info from MITRE
            metadata = mitre_data.get("cveMetadata", {})
            cna_container = mitre_data.get("containers", {}).get("cna", {})
            
            # Extract description from MITRE (more detailed than NVD)
            description = "N/A"
            descriptions = cna_container.get("descriptions", [])
            if descriptions and len(descriptions) > 0:
                description = descriptions[0].get("value", "N/A")
            
            # Extract affected products and versions from MITRE
            affected_products = []
            affected_versions = []
            platform = "N/A"
            
            affected = cna_container.get("affected", [])
            if affected and len(affected) > 0:
                first_affected = affected[0]
                product_name = first_affected.get("product", "N/A")
                affected_products.append({"product": product_name})
                
                platforms = first_affected.get("platforms", [])
                if platforms:
                    platform = platforms[0]
                
                versions = first_affected.get("versions", [])
                for version in versions:
                    affected_versions.append(version.get("version", "N/A"))
            
            # Extract references from MITRE
            references = []
            ref_array = cna_container.get("references", [])
            for ref in ref_array:
                references.append(ref.get("url", ""))
            
            # Extract CWE information
            cwe_description = "N/A"
            problem_types = cna_container.get("problemTypes", [])
            if problem_types and len(problem_types) > 0:
                descriptions = problem_types[0].get("descriptions", [])
                if descriptions and len(descriptions) > 0:
                    cwe_description = descriptions[0].get("description", "N/A")
            
            # Extract CAPEC information
            capec_description = "N/A"
            impacts = cna_container.get("impacts", [])
            if impacts and len(impacts) > 0:
                impact_descriptions = impacts[0].get("descriptions", [])
                if impact_descriptions and len(impact_descriptions) > 0:
                    capec_description = impact_descriptions[0].get("value", "N/A")
            
            # Extract credits
            credits = []
            credit_array = cna_container.get("credits", [])
            for credit in credit_array:
                credits.append(credit.get("value", "N/A"))
            
            # Build comprehensive CVE info
            return {
                "cve_id": cve_id,
                "description": description,
                "published_date": published_date,
                "last_modified": last_modified,
                "severity": severity,
                "cvss_score": cvss_score,
                "affected_products": affected_products,
                "affected_versions": affected_versions,
                "platform": platform,
                "references": references,
                "state": metadata.get("state", "N/A"),
                "date_reserved": metadata.get("dateReserved", "N/A"),
                "date_updated": metadata.get("dateUpdated", "N/A"),
                "cwe_description": cwe_description,
                "capec_description": capec_description,
                "credits": credits,
                "data_source": "nvd_mitre"
            }
            
        except Exception as e:
            logger.error(f"Error merging NVD/MITRE data: {e}")
            # Fallback to NVD-only data
            return self._create_nvd_only_cve(nvd_data, severity, cvss_score)
    
    def _create_nvd_only_cve(self, nvd_data: Dict, severity: str, cvss_score: float) -> Dict:
        """Create CVE info using only NVD data as fallback"""
        return {
            "cve_id": nvd_data.get("id", ""),
            "description": self._extract_description(nvd_data),
            "published_date": nvd_data.get("published", ""),
            "last_modified": nvd_data.get("lastModified", ""),
            "severity": severity,
            "cvss_score": cvss_score,
            "affected_products": self._extract_affected_products(nvd_data),
            "references": self._extract_references(nvd_data),
            "affected_versions": [],
            "platform": "N/A",
            "state": "N/A",
            "date_reserved": "N/A",
            "date_updated": "N/A",
            "cwe_description": "N/A",
            "capec_description": "N/A",
            "credits": [],
            "data_source": "nvd_only"
        }
    
    def _extract_description(self, cve_data: Dict) -> str:
        """Extract description from CVE data"""
        descriptions = cve_data.get("descriptions", [])
        for desc in descriptions:
            if desc.get("lang") == "en":
                return desc.get("value", "")
        return "No description available"
    
    def _extract_affected_products(self, cve_data: Dict) -> List[str]:
        """Extract affected products from CVE data"""
        products = []
        configurations = cve_data.get("configurations", [])
        
        for config in configurations:
            nodes = config.get("nodes", [])
            for node in nodes:
                cpe_matches = node.get("cpeMatch", [])
                for match in cpe_matches:
                    cpe_name = match.get("criteria", "")
                    if cpe_name.startswith("cpe:"):
                        # Extract product name from CPE
                        parts = cpe_name.split(":")
                        if len(parts) >= 5:
                            vendor = parts[3]
                            product = parts[4]
                            products.append(f"{vendor} {product}")
        
        return list(set(products))  # Remove duplicates
    
    def _extract_references(self, cve_data: Dict) -> List[str]:
        """Extract references from CVE data"""
        references = []
        ref_data = cve_data.get("references", [])
        
        for ref in ref_data:
            url = ref.get("url", "")
            if url:
                references.append(url)
        
        return references
    
    def _extract_severity(self, cve_data: Dict) -> str:
        """Extract severity from CVE data"""
        metrics = cve_data.get("metrics", {})
        
        if "cvssMetricV31" in metrics:
            return metrics["cvssMetricV31"][0]["cvssData"].get("baseSeverity", "unknown").lower()
        elif "cvssMetricV30" in metrics:
            return metrics["cvssMetricV30"][0]["cvssData"].get("baseSeverity", "unknown").lower()
        elif "cvssMetricV2" in metrics:
            score = metrics["cvssMetricV2"][0]["cvssData"].get("baseScore", 0.0)
            return self._cvss2_to_severity(score)
        
        return "unknown"
    
    def _extract_cvss_score(self, cve_data: Dict) -> float:
        """Extract CVSS score from CVE data"""
        metrics = cve_data.get("metrics", {})
        
        if "cvssMetricV31" in metrics:
            return metrics["cvssMetricV31"][0]["cvssData"].get("baseScore", 0.0)
        elif "cvssMetricV30" in metrics:
            return metrics["cvssMetricV30"][0]["cvssData"].get("baseScore", 0.0)
        elif "cvssMetricV2" in metrics:
            return metrics["cvssMetricV2"][0]["cvssData"].get("baseScore", 0.0)
        
        return 0.0
    
    def _cvss2_to_severity(self, score: float) -> str:
        """Convert CVSS v2 score to severity"""
        if score >= 7.0:
            return "high"
        elif score >= 4.0:
            return "medium"
        elif score > 0.0:
            return "low"
        else:
            return "unknown"
    
    
