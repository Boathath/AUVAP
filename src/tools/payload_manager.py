"""
Dynamic Payload Manager for Metasploit Integration.

This module provides intelligent, scalable payload selection by querying
Metasploit directly for compatible payloads rather than using hardcoded mappings.

Key Features:
- Queries Metasploit RPC for module metadata (platform, arch, targets)
- Dynamically determines OS from compatible payloads
- No hardcoded CVE or module mappings
- Automatically scales to new modules/CVEs
"""

import logging
import re
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, field


@dataclass
class ModuleMetadata:
    """Metadata about a Metasploit module."""

    name: str
    platforms: List[str] = field(default_factory=list)
    architectures: List[str] = field(default_factory=list)
    targets: List[str] = field(default_factory=list)
    default_target: int = 0
    description: str = ""


@dataclass
class PayloadInfo:
    """Information about a payload."""

    name: str
    description: str = ""
    platform: str = ""
    arch: str = ""
    payload_type: str = ""  # bind, reverse, inline, staged, etc.
    rank: int = 0  # Higher is better


@dataclass
class PayloadSelectionResult:
    """Result of payload selection."""

    selected_payload: Optional[str]
    compatible_payloads: List[str]
    selection_reason: str
    fallback_payloads: List[str] = field(default_factory=list)
    detected_platform: str = ""
    detected_arch: str = ""


class PayloadManager:
    """
    Manages dynamic payload selection for Metasploit modules.

    Key features:
    - Queries Metasploit RPC for compatible payloads
    - Ranks payloads by reliability and preference
    - Provides fallback strategies when queries fail
    - Scalable to new CVEs without code changes
    - Infers target OS from services/ports for better payload selection
    """

    # Payload type preferences (higher = better for pentesting)
    PAYLOAD_TYPE_RANKS = {
        "meterpreter": 100,  # Most capable
        "shell": 80,  # Simple but reliable
        "exec": 60,  # Command execution
        "interact": 50,  # Interactive
        "generic": 40,  # Generic fallback
    }

    # Connection type preferences (bind preferred for lab environments)
    CONNECTION_TYPE_RANKS = {
        "bind_tcp": 100,  # Most reliable in labs
        "bind_perl": 95,  # Perl-based bind (very reliable)
        "bind_ruby": 90,  # Ruby-based bind
        "bind_netcat": 85,  # Netcat bind
        "reverse_tcp": 70,  # Reverse (needs routing)
        "reverse_perl": 65,
        "reverse_ruby": 60,
        "reverse_bash": 55,
        "interact": 50,  # Simple interaction
    }

    # Platform preferences - prioritize Unix/Linux for common vulnerable services
    # Most CTF/lab targets (Metasploitable, DVWA, etc.) are Linux-based
    PLATFORM_RANKS = {
        "cmd/unix": 100,  # Most compatible for Unix/Linux targets
        "linux/x64": 95,
        "linux/x86": 90,
        "unix": 85,
        "bsd": 80,
        "java": 75,
        "python": 70,
        "php": 65,
        "windows/x64": 40,  # Lower priority - use only if confirmed Windows
        "windows": 35,
        "generic": 30,
    }

    # Services that typically indicate a Unix/Linux target
    UNIX_SERVICE_INDICATORS = {
        "vsftpd", "proftpd", "pure-ftpd", "wu-ftpd",  # FTP servers
        "openssh", "dropbear",  # SSH servers
        "unrealircd", "inspircd", "ngircd",  # IRC servers
        "apache", "nginx", "lighttpd",  # Web servers
        "mysql", "mariadb", "postgresql", "postgres",  # DB servers
        "samba", "smbd", "nmbd",  # Samba (even on SMB ports)
        "bind", "dnsmasq",  # DNS
        "postfix", "exim", "sendmail", "dovecot",  # Mail
        "vnc", "x11vnc", "tightvnc", "tigervnc",  # VNC (usually Linux in labs)
        "tomcat", "jetty", "jboss", "wildfly",  # Java app servers
        "distcc", "rsyncd", "nfs",  # Common Linux services
    }

    # Services that typically indicate a Windows target
    WINDOWS_SERVICE_INDICATORS = {
        "microsoft-ds", "netbios-ssn",  # SMB (native Windows)
        "ms-wbt-server", "rdp",  # RDP
        "msrpc", "epmap",  # RPC
        "iis", "microsoft-iis",  # IIS
        "mssql", "ms-sql",  # SQL Server
        "exchange",  # Exchange
    }

    # Port-based OS inference for common vulnerable services
    PORT_OS_HINTS = {
        # Unix/Linux-leaning ports (common in CTF/lab environments)
        21: "unix",    # FTP - vsftpd, proftpd common
        22: "unix",    # SSH - OpenSSH
        23: "unix",    # Telnet
        25: "unix",    # SMTP
        53: "unix",    # DNS
        80: "unix",    # HTTP (Apache/Nginx common in labs)
        111: "unix",   # RPC
        512: "unix",   # rexec
        513: "unix",   # rlogin
        514: "unix",   # rsh
        1099: "java",  # Java RMI
        1524: "unix",  # Ingreslock (common backdoor)
        2049: "unix",  # NFS
        2121: "unix",  # FTP alternate
        3306: "unix",  # MySQL
        3632: "unix",  # distcc
        5432: "unix",  # PostgreSQL
        5900: "unix",  # VNC
        6000: "unix",  # X11
        6667: "unix",  # IRC
        6697: "unix",  # IRC SSL
        8009: "java",  # AJP (Tomcat)
        8080: "unix",  # HTTP alternate (Tomcat common)
        8180: "java",  # Tomcat alternate
        8443: "unix",  # HTTPS alternate
        # Windows-leaning ports
        135: "windows",   # MSRPC
        139: "windows",   # NetBIOS (but Samba exists)
        445: "windows",   # SMB (but Samba exists)
        1433: "windows",  # MSSQL
        3389: "windows",  # RDP
    }

    def __init__(self, msf_client=None):
        """
        Initialize PayloadManager.

        Args:
            msf_client: Optional Metasploit RPC client for querying payloads
        """
        self.msf_client = msf_client
        self.logger = logging.getLogger(__name__)
        self._payload_cache: Dict[str, List[str]] = {}
        self._metadata_cache: Dict[str, ModuleMetadata] = {}

    def set_client(self, msf_client) -> None:
        """Set or update the Metasploit RPC client."""
        self.msf_client = msf_client
        self._payload_cache.clear()
        self._metadata_cache.clear()

    def infer_target_os(
        self,
        module_path: str,
        port: Optional[int] = None,
        service: Optional[str] = None,
    ) -> str:
        """
        Infer the target operating system from available context.

        Uses multiple signals to determine the most likely target OS:
        1. Module path keywords (most reliable)
        2. Service name indicators
        3. Port-based heuristics
        4. Default to unix for unknown (safer for CTF/lab environments)

        Args:
            module_path: Full path to the exploit module
            port: Target port number (optional)
            service: Service name/banner (optional)

        Returns:
            Inferred platform: 'unix', 'windows', 'java', or 'unknown'
        """
        module_lower = module_path.lower()

        # 1. Check module path for explicit OS indicators (most reliable)
        if "/windows/" in module_lower or "win32" in module_lower:
            return "windows"
        if "/linux/" in module_lower:
            return "unix"
        if "/unix/" in module_lower or "/bsd/" in module_lower:
            return "unix"
        if "/osx/" in module_lower or "/apple" in module_lower:
            return "unix"
        if "/java/" in module_lower:
            return "java"
        if "/android/" in module_lower:
            return "unix"

        # 2. Check service name for OS indicators
        if service:
            service_lower = service.lower()
            # Check for Windows service indicators
            for indicator in self.WINDOWS_SERVICE_INDICATORS:
                if indicator in service_lower:
                    self.logger.debug(
                        f"Detected Windows from service indicator: {indicator}"
                    )
                    return "windows"
            # Check for Unix service indicators
            for indicator in self.UNIX_SERVICE_INDICATORS:
                if indicator in service_lower:
                    self.logger.debug(
                        f"Detected Unix from service indicator: {indicator}"
                    )
                    return "unix"

        # 3. Use port-based heuristics
        if port and port in self.PORT_OS_HINTS:
            hint = self.PORT_OS_HINTS[port]
            self.logger.debug(f"Using port-based OS hint for port {port}: {hint}")
            return hint

        # 4. Check for multi-platform modules (often target Unix in practice)
        if "/multi/" in module_lower:
            # Multi-platform modules - default to unix as it's more common in labs
            # Unless we have Windows-specific keywords
            if any(w in module_lower for w in ["smb", "rdp", "mssql", "iis"]):
                return "windows"
            return "unix"

        # 5. Default to unix for CTF/lab environments
        # Most vulnerable targets (Metasploitable, DVWA, etc.) are Linux-based
        self.logger.debug(
            f"No OS indicators found for {module_path}, defaulting to unix"
        )
        return "unix"

    def get_module_metadata(self, module_path: str) -> ModuleMetadata:
        """
        Query Metasploit for module metadata including platform and architecture.

        This is the key method for dynamic OS detection - it queries
        Metasploit directly rather than parsing module paths.

        Args:
            module_path: Full path to the exploit module

        Returns:
            ModuleMetadata with platform, arch, and target information
        """
        # Check cache
        if module_path in self._metadata_cache:
            return self._metadata_cache[module_path]

        metadata = ModuleMetadata(name=module_path)

        if not self.msf_client:
            return metadata

        try:
            # Method 1: Use module.info RPC call
            result = self.msf_client.call("module.info", ["exploit", module_path])
            if result and isinstance(result, dict):
                # Extract platforms
                platforms = result.get("platform", [])
                if isinstance(platforms, str):
                    platforms = [platforms]
                metadata.platforms = platforms

                # Extract architectures
                archs = result.get("arch", [])
                if isinstance(archs, str):
                    archs = [archs]
                metadata.architectures = archs

                # Extract targets
                targets = result.get("targets", [])
                if isinstance(targets, list):
                    metadata.targets = [
                        t.get("name", str(t)) if isinstance(t, dict) else str(t)
                        for t in targets
                    ]

                metadata.default_target = result.get("default_target", 0)
                metadata.description = result.get("description", "")

                self.logger.info(
                    f"Module {module_path}: platforms={metadata.platforms}, "
                    f"archs={metadata.architectures}"
                )
        except Exception as e:
            self.logger.debug(f"Failed to get module info via RPC: {e}")

        # Method 2: Try loading the module directly
        if not metadata.platforms:
            try:
                exploit = self.msf_client.modules.use("exploit", module_path)
                if hasattr(exploit, "info") and isinstance(exploit.info, dict):
                    info = exploit.info
                    if "platform" in info:
                        platforms = info["platform"]
                        metadata.platforms = (
                            [platforms] if isinstance(platforms, str) else platforms
                        )
                    if "arch" in info:
                        archs = info["arch"]
                        metadata.architectures = (
                            [archs] if isinstance(archs, str) else archs
                        )
            except Exception as e:
                self.logger.debug(f"Failed to load module for metadata: {e}")

        # Cache the result
        self._metadata_cache[module_path] = metadata
        return metadata

    def detect_platform_from_payloads(self, payloads: List[str]) -> Tuple[str, str]:
        """
        Dynamically detect platform and architecture from compatible payloads.

        This is a fallback method that analyzes payload names to determine
        the target platform. This works even without module.info data.

        Args:
            payloads: List of compatible payload paths

        Returns:
            Tuple of (platform, architecture)
        """
        if not payloads:
            return ("unknown", "unknown")

        # Count platform occurrences in payloads
        platform_counts: Dict[str, int] = {}
        arch_counts: Dict[str, int] = {}

        # Platform patterns to look for in payload names
        platform_patterns = {
            "windows": ["windows/", "win/"],
            "linux": ["linux/"],
            "unix": ["unix/", "cmd/unix"],
            "osx": ["osx/", "apple_ios/"],
            "java": ["java/"],
            "python": ["python/"],
            "php": ["php/"],
            "ruby": ["ruby/"],
            "nodejs": ["nodejs/"],
            "android": ["android/"],
        }

        # Architecture patterns
        arch_patterns = {
            "x64": ["x64/", "/x64", "64"],
            "x86": ["x86/", "/x86", "86"],
            "arm": ["arm/", "aarch"],
            "mips": ["mips/"],
            "ppc": ["ppc/"],
        }

        for payload in payloads:
            payload_lower = payload.lower()

            # Detect platform
            for platform, patterns in platform_patterns.items():
                for pattern in patterns:
                    if pattern in payload_lower:
                        platform_counts[platform] = platform_counts.get(platform, 0) + 1
                        break

            # Detect architecture
            for arch, patterns in arch_patterns.items():
                for pattern in patterns:
                    if pattern in payload_lower:
                        arch_counts[arch] = arch_counts.get(arch, 0) + 1
                        break

        # Return most common platform and arch
        detected_platform = "unknown"
        detected_arch = "unknown"

        if platform_counts:
            detected_platform = max(
                platform_counts.keys(), key=lambda k: platform_counts[k]
            )

        if arch_counts:
            detected_arch = max(arch_counts.keys(), key=lambda k: arch_counts[k])

        self.logger.debug(
            f"Detected from payloads: platform={detected_platform}, arch={detected_arch}"
        )
        return (detected_platform, detected_arch)

    def get_compatible_payloads(self, module_path: str) -> List[str]:
        """
        Query Metasploit for payloads compatible with a module.

        Args:
            module_path: Full path to the exploit module

        Returns:
            List of compatible payload paths, sorted by preference
        """
        # Check cache first
        if module_path in self._payload_cache:
            return self._payload_cache[module_path]

        compatible = []

        if self.msf_client:
            try:
                # Method 1: Use module.compatible_payloads RPC call
                result = self.msf_client.call(
                    "module.compatible_payloads", [module_path]
                )
                if result and isinstance(result, dict):
                    payloads = result.get("payloads", [])
                    if payloads:
                        compatible = payloads
                        self.logger.info(
                            f"Found {len(compatible)} compatible payloads for {module_path}"
                        )
            except Exception as e:
                self.logger.debug(f"RPC compatible_payloads failed: {e}")

            # Method 2: Try loading the module and getting compatible payloads
            if not compatible:
                try:
                    exploit = self.msf_client.modules.use("exploit", module_path)
                    if hasattr(exploit, "compatible_payloads"):
                        compatible = exploit.compatible_payloads
                    elif hasattr(exploit, "payloads"):
                        compatible = exploit.payloads
                except Exception as e:
                    self.logger.debug(f"Module payloads query failed: {e}")

            # Method 3: Try getting target payloads
            if not compatible:
                try:
                    result = self.msf_client.call(
                        "module.target_compatible_payloads",
                        [module_path, 0],  # Target 0 is usually default
                    )
                    if result and isinstance(result, dict):
                        compatible = result.get("payloads", [])
                except Exception as e:
                    self.logger.debug(f"Target payloads query failed: {e}")

        # Cache the result
        if compatible:
            self._payload_cache[module_path] = compatible

        return compatible

    def rank_payload(self, payload_path: str, target_platform: str = "") -> int:
        """
        Calculate a ranking score for a payload.

        Args:
            payload_path: Full path to the payload
            target_platform: Target platform hint (unix, windows, etc.)

        Returns:
            Integer score (higher is better)
        """
        score = 0
        payload_lower = payload_path.lower()

        # Platform scoring
        for platform, rank in self.PLATFORM_RANKS.items():
            if platform in payload_lower:
                # Boost score if platform matches target
                if target_platform and target_platform.lower() in platform:
                    score += rank * 2
                else:
                    score += rank
                break

        # Connection type scoring
        for conn_type, rank in self.CONNECTION_TYPE_RANKS.items():
            if conn_type.replace("_", "/") in payload_lower or conn_type in payload_lower:
                score += rank
                break

        # Payload type scoring
        for payload_type, rank in self.PAYLOAD_TYPE_RANKS.items():
            if payload_type in payload_lower:
                score += rank
                break

        # Penalty for staged payloads (more complex, can fail)
        if "/staged/" in payload_lower or "stager" in payload_lower:
            score -= 20

        # Bonus for known reliable payloads
        reliable_patterns = [
            "cmd/unix/bind_perl",
            "cmd/unix/interact",
            "cmd/unix/bind_netcat",
            "cmd/unix/reverse_perl",
        ]
        for pattern in reliable_patterns:
            if pattern in payload_lower:
                score += 50
                break

        return score

    def select_best_payload(
        self,
        module_path: str,
        target_platform: str = "",
        preferred_type: str = "bind",
        port: Optional[int] = None,
        service: Optional[str] = None,
    ) -> PayloadSelectionResult:
        """
        Select the best payload for a module using dynamic detection.

        This method uses a multi-tier approach:
        1. Query Metasploit for compatible payloads (most reliable)
        2. Query module metadata for platform/arch
        3. Detect platform from payload names
        4. Infer OS from service/port context
        5. Fall back to module path inference (last resort)

        Args:
            module_path: Full path to the exploit module
            target_platform: Target platform hint (optional)
            preferred_type: Preferred connection type (bind/reverse)
            port: Target port for OS inference (optional)
            service: Target service name for OS inference (optional)

        Returns:
            PayloadSelectionResult with selected payload and alternatives
        """
        detected_platform = target_platform
        detected_arch = ""

        # Use our OS inference if no platform specified
        if not detected_platform:
            detected_platform = self.infer_target_os(module_path, port, service)
            self.logger.info(
                f"Inferred target OS for {module_path}: {detected_platform} "
                f"(port={port}, service={service})"
            )

        # Step 1: Get compatible payloads from Metasploit
        compatible = self.get_compatible_payloads(module_path)

        if compatible:
            # Step 2: Detect platform from compatible payloads (dynamic)
            payload_platform, payload_arch = self.detect_platform_from_payloads(
                compatible
            )

            # Use detected platform from payloads if we only had inference
            if detected_platform in ("unix", "unknown") and payload_platform != "unknown":
                # Filter compatible payloads to prefer our inferred platform
                # but don't override if Metasploit has strong platform data
                pass  # Keep using inferred platform for ranking

            if not detected_arch:
                detected_arch = payload_arch

            # Step 3: Also try to get module metadata for additional context
            if self.msf_client:
                metadata = self.get_module_metadata(module_path)
                if metadata.architectures and not detected_arch:
                    detected_arch = metadata.architectures[0]

            # Rank all compatible payloads with platform awareness
            ranked = [
                (self.rank_payload(p, detected_platform), p) for p in compatible
            ]

            # Boost preferred type
            if preferred_type:
                ranked = [
                    (score + 30 if preferred_type in p.lower() else score, p)
                    for score, p in ranked
                ]

            # Additional boost for matching inferred OS
            if detected_platform == "unix":
                ranked = [
                    (score + 50 if any(u in p.lower() for u in ["unix", "linux", "cmd/unix"]) else score, p)
                    for score, p in ranked
                ]
            elif detected_platform == "windows":
                ranked = [
                    (score + 50 if "windows" in p.lower() else score, p)
                    for score, p in ranked
                ]
            elif detected_platform == "java":
                ranked = [
                    (score + 50 if "java" in p.lower() else score, p)
                    for score, p in ranked
                ]

            # Sort by score descending
            ranked.sort(key=lambda x: x[0], reverse=True)

            best_payload = ranked[0][1] if ranked else None
            all_payloads = [p for _, p in ranked]

            return PayloadSelectionResult(
                selected_payload=best_payload,
                compatible_payloads=all_payloads[:10],
                selection_reason=(
                    f"Dynamically selected from {len(compatible)} compatible payloads "
                    f"(platform: {detected_platform}, arch: {detected_arch})"
                ),
                fallback_payloads=all_payloads[1:5] if len(all_payloads) > 1 else [],
                detected_platform=detected_platform,
                detected_arch=detected_arch,
            )

        # Step 4: No compatible payloads from Metasploit - try module metadata
        if self.msf_client:
            metadata = self.get_module_metadata(module_path)
            if metadata.platforms:
                detected_platform = metadata.platforms[0]
                return self._build_payload_for_platform(
                    detected_platform,
                    metadata.architectures[0] if metadata.architectures else "",
                    preferred_type,
                    f"Inferred from module metadata (platform: {detected_platform})",
                )

        # Step 5: Last resort - infer from module path with our OS detection
        return self._infer_payload_from_module(
            module_path, detected_platform, preferred_type
        )

    def _build_payload_for_platform(
        self,
        platform: str,
        arch: str,
        preferred_type: str,
        reason: str,
    ) -> PayloadSelectionResult:
        """
        Build payload candidates for a known platform.

        This is used when we have platform info from module metadata
        but no compatible payloads list from Metasploit.
        """
        # Platform to payload mapping (bind preferred)
        platform_payloads = {
            "windows": [
                "windows/x64/meterpreter/bind_tcp",
                "windows/meterpreter/bind_tcp",
                "windows/x64/shell_bind_tcp",
                "windows/shell_bind_tcp",
            ],
            "linux": [
                "linux/x64/meterpreter/bind_tcp",
                "linux/x64/shell_bind_tcp",
                "cmd/unix/bind_perl",
                "cmd/unix/bind_netcat",
            ],
            "unix": [
                "cmd/unix/bind_perl",
                "cmd/unix/bind_netcat",
                "cmd/unix/reverse_perl",
                "cmd/unix/interact",
            ],
            "osx": [
                "osx/x64/meterpreter/bind_tcp",
                "osx/x64/shell_bind_tcp",
                "cmd/unix/bind_perl",
            ],
            "java": [
                "java/meterpreter/bind_tcp",
                "java/shell/bind_tcp",
                "java/meterpreter/reverse_tcp",
            ],
            "python": [
                "python/meterpreter/bind_tcp",
                "python/shell_bind_tcp",
                "cmd/unix/bind_perl",
            ],
            "php": [
                "php/meterpreter/bind_tcp",
                "php/bind_perl",
                "cmd/unix/bind_perl",
            ],
        }

        # Get candidates for platform
        candidates = platform_payloads.get(
            platform.lower(),
            ["cmd/unix/bind_perl", "cmd/unix/bind_netcat"],  # Default
        )

        # Apply arch preference
        if arch and "64" in arch:
            candidates = sorted(
                candidates, key=lambda x: "x64" in x or "64" in x, reverse=True
            )

        # Apply connection type preference
        if preferred_type == "reverse":
            candidates = sorted(
                candidates, key=lambda x: "reverse" in x.lower(), reverse=True
            )

        return PayloadSelectionResult(
            selected_payload=candidates[0] if candidates else "cmd/unix/bind_perl",
            compatible_payloads=candidates,
            selection_reason=reason,
            fallback_payloads=candidates[1:5] if len(candidates) > 1 else [],
            detected_platform=platform,
            detected_arch=arch,
        )

    def _infer_payload_from_module(
        self,
        module_path: str,
        target_platform: str = "",
        preferred_type: str = "bind",
    ) -> PayloadSelectionResult:
        """
        Infer best payload from module path when Metasploit query fails.

        This is the last resort fallback that parses module paths.
        The platform detection is kept minimal and generic.
        """
        module_lower = module_path.lower()

        # Detect platform from module path (minimal, generic patterns)
        platform = target_platform
        arch = ""

        if not platform:
            # Simple platform detection from common path patterns
            if "/windows/" in module_lower:
                platform = "windows"
                arch = "x64" if "x64" in module_lower else "x86"
            elif "/linux/" in module_lower:
                platform = "linux"
                arch = "x64" if "x64" in module_lower else ""
            elif "/unix/" in module_lower or "/bsd/" in module_lower:
                platform = "unix"
            elif "/osx/" in module_lower or "/apple" in module_lower:
                platform = "osx"
            elif "/java/" in module_lower:
                platform = "java"
            elif "/php/" in module_lower:
                platform = "php"
            elif "/python/" in module_lower:
                platform = "python"
            elif "/multi/" in module_lower:
                # Multi-platform - default to unix-compatible
                platform = "unix"
            else:
                platform = "unix"  # Safe default

        # Use the platform-based builder
        return self._build_payload_for_platform(
            platform,
            arch,
            preferred_type,
            f"Inferred from module path (platform: {platform})",
        )



    def validate_payload(self, module_path: str, payload_path: str) -> Tuple[bool, str]:
        """
        Validate if a payload is compatible with a module.

        Args:
            module_path: Full path to the exploit module
            payload_path: Full path to the payload

        Returns:
            Tuple of (is_valid, reason)
        """
        if not self.msf_client:
            return True, "Cannot validate without Metasploit connection (assumed valid)"

        compatible = self.get_compatible_payloads(module_path)

        if not compatible:
            return True, "No compatibility data available (assumed valid)"

        if payload_path in compatible:
            return True, "Payload is in compatible payloads list"

        # Check for partial match (some payloads have variations)
        payload_base = payload_path.rsplit("/", 1)[-1]
        for comp in compatible:
            if payload_base in comp:
                return True, f"Payload matches compatible variant: {comp}"

        return False, f"Payload not in {len(compatible)} compatible payloads"

    def get_payload_info_for_llm(self, module_path: str) -> Dict[str, Any]:
        """
        Get payload information formatted for LLM consumption.

        This provides the LLM with actual compatible payloads so it can
        make informed decisions rather than guessing.

        Args:
            module_path: Full path to the exploit module

        Returns:
            Dictionary with payload information for LLM
        """
        result = self.select_best_payload(module_path)

        return {
            "recommended_payload": result.selected_payload,
            "compatible_payloads": result.compatible_payloads,
            "fallback_payloads": result.fallback_payloads,
            "selection_reason": result.selection_reason,
            "usage_hint": (
                f"Use '{result.selected_payload}' as the primary payload. "
                f"If it fails, try these fallbacks in order: {result.fallback_payloads[:3]}"
            ),
        }

    def get_all_fallbacks(self, module_path: str) -> List[str]:
        """
        Get all fallback payloads for a module, ordered by preference.

        This is used when the primary payload fails and we need to try alternatives.
        """
        result = self.select_best_payload(module_path)

        # Start with compatible payloads
        fallbacks = list(result.compatible_payloads)

        # Add universal fallbacks that might not be in the compatible list
        universal_fallbacks = [
            "cmd/unix/bind_perl",
            "cmd/unix/bind_netcat",
            "cmd/unix/interact",
            "cmd/unix/reverse_perl",
            "cmd/unix/reverse_bash",
            "generic/shell_bind_tcp",
        ]

        for fb in universal_fallbacks:
            if fb not in fallbacks:
                fallbacks.append(fb)

        return fallbacks
