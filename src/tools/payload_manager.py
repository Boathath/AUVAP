"""
Dynamic Payload Manager for Metasploit Integration.

This module provides intelligent, scalable payload selection by querying
Metasploit directly for compatible payloads rather than using hardcoded mappings.
"""

import logging
import re
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, field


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


class PayloadManager:
    """
    Manages dynamic payload selection for Metasploit modules.

    Key features:
    - Queries Metasploit RPC for compatible payloads
    - Ranks payloads by reliability and preference
    - Provides fallback strategies when queries fail
    - Scalable to new CVEs without code changes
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

    # Platform preferences
    PLATFORM_RANKS = {
        "cmd/unix": 100,  # Most compatible for Unix
        "linux/x64": 95,
        "linux/x86": 90,
        "unix": 85,
        "bsd": 80,
        "java": 75,
        "python": 70,
        "php": 65,
        "windows/x64": 60,
        "windows": 55,
        "generic": 40,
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

    def set_client(self, msf_client) -> None:
        """Set or update the Metasploit RPC client."""
        self.msf_client = msf_client
        self._payload_cache.clear()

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
    ) -> PayloadSelectionResult:
        """
        Select the best payload for a module.

        Args:
            module_path: Full path to the exploit module
            target_platform: Target platform hint
            preferred_type: Preferred connection type (bind/reverse)

        Returns:
            PayloadSelectionResult with selected payload and alternatives
        """
        # Get compatible payloads from Metasploit
        compatible = self.get_compatible_payloads(module_path)

        if compatible:
            # Rank all compatible payloads
            ranked = [
                (self.rank_payload(p, target_platform), p) for p in compatible
            ]

            # Boost preferred type
            if preferred_type:
                ranked = [
                    (score + 30 if preferred_type in p.lower() else score, p)
                    for score, p in ranked
                ]

            # Sort by score descending
            ranked.sort(key=lambda x: x[0], reverse=True)

            best_payload = ranked[0][1] if ranked else None
            all_payloads = [p for _, p in ranked]

            return PayloadSelectionResult(
                selected_payload=best_payload,
                compatible_payloads=all_payloads[:10],  # Top 10
                selection_reason=f"Selected from {len(compatible)} compatible payloads via Metasploit query",
                fallback_payloads=all_payloads[1:5] if len(all_payloads) > 1 else [],
            )

        # Fallback: Infer from module path
        return self._infer_payload_from_module(module_path, target_platform, preferred_type)

    def _infer_payload_from_module(
        self,
        module_path: str,
        target_platform: str = "",
        preferred_type: str = "bind",
    ) -> PayloadSelectionResult:
        """
        Infer best payload from module path when Metasploit query fails.

        This is a fallback strategy that uses module path patterns to
        determine likely compatible payloads.
        """
        module_lower = module_path.lower()

        # Determine target OS from module path
        if "/unix/" in module_lower or "/bsd/" in module_lower:
            os_type = "unix"
        elif "/linux/" in module_lower:
            os_type = "linux"
        elif "/windows/" in module_lower:
            os_type = "windows"
        elif "/multi/" in module_lower:
            os_type = "multi"
        else:
            os_type = "unknown"

        # Determine service type from module path
        service_type = self._detect_service_from_module(module_lower)

        # Build payload candidates based on OS and service
        candidates = self._build_payload_candidates(os_type, service_type, preferred_type)

        if candidates:
            return PayloadSelectionResult(
                selected_payload=candidates[0],
                compatible_payloads=candidates,
                selection_reason=f"Inferred from module path (OS: {os_type}, Service: {service_type})",
                fallback_payloads=candidates[1:] if len(candidates) > 1 else [],
            )

        # Ultimate fallback
        ultimate_fallback = "cmd/unix/bind_perl"
        return PayloadSelectionResult(
            selected_payload=ultimate_fallback,
            compatible_payloads=[ultimate_fallback],
            selection_reason="Using universal fallback payload",
            fallback_payloads=[
                "cmd/unix/bind_netcat",
                "cmd/unix/interact",
                "cmd/unix/reverse_perl",
            ],
        )

    def _detect_service_from_module(self, module_lower: str) -> str:
        """Detect service type from module path."""
        service_patterns = {
            "irc": ["irc", "unreal"],
            "ftp": ["ftp", "vsftpd", "proftpd"],
            "ssh": ["ssh", "sshexec"],
            "smb": ["smb", "samba", "cifs"],
            "http": ["http", "apache", "tomcat", "struts", "jboss"],
            "postgres": ["postgres", "postgresql"],
            "mysql": ["mysql"],
            "java": ["java", "rmi", "jmx"],
            "php": ["php"],
            "distcc": ["distcc"],
            "vnc": ["vnc"],
        }

        for service, patterns in service_patterns.items():
            if any(p in module_lower for p in patterns):
                return service

        return "generic"

    def _build_payload_candidates(
        self,
        os_type: str,
        service_type: str,
        preferred_type: str,
    ) -> List[str]:
        """Build list of payload candidates based on OS and service."""
        candidates = []

        # OS-specific payloads (prioritize these first for correct platform)
        os_payloads = {
            "unix": [
                "cmd/unix/bind_perl",
                "cmd/unix/bind_netcat",
                "cmd/unix/reverse_perl",
                "cmd/unix/interact",
            ],
            "linux": [
                "cmd/unix/bind_perl",
                "linux/x64/shell_bind_tcp",
                "linux/x64/meterpreter/bind_tcp",
                "cmd/unix/reverse_perl",
            ],
            "windows": [
                "windows/x64/meterpreter/bind_tcp",
                "windows/x64/shell_bind_tcp",
                "windows/meterpreter/bind_tcp",
                "windows/shell_bind_tcp",
            ],
            "multi": [
                "cmd/unix/bind_perl",
                "java/meterpreter/bind_tcp",
                "python/meterpreter/bind_tcp",
                "php/bind_perl",
            ],
        }

        # Add OS-specific payloads FIRST (highest priority for platform match)
        if os_type in os_payloads:
            candidates.extend(os_payloads[os_type])

        # Service-specific payloads (with OS awareness)
        service_payloads_unix = {
            "irc": ["cmd/unix/bind_perl", "cmd/unix/reverse_perl"],
            "ftp": ["cmd/unix/interact", "cmd/unix/bind_perl"],
            "ssh": ["cmd/unix/bind_perl", "cmd/unix/reverse_bash"],
            "smb": ["cmd/unix/bind_netcat", "cmd/unix/bind_perl"],
            "http": ["cmd/unix/bind_perl", "java/meterpreter/bind_tcp"],
            "postgres": ["cmd/unix/bind_perl", "cmd/unix/reverse_perl"],
            "mysql": ["cmd/unix/bind_perl"],
            "java": ["java/meterpreter/bind_tcp", "java/shell/bind_tcp"],
            "php": ["php/bind_perl", "php/meterpreter/bind_tcp"],
            "distcc": ["cmd/unix/bind_perl"],
            "vnc": ["cmd/unix/bind_perl"],
        }

        service_payloads_windows = {
            "smb": ["windows/x64/meterpreter/bind_tcp", "windows/meterpreter/bind_tcp"],
            "http": ["windows/x64/meterpreter/bind_tcp", "windows/meterpreter/bind_tcp"],
            "rdp": ["windows/x64/meterpreter/bind_tcp"],
            "mssql": ["windows/meterpreter/bind_tcp"],
        }

        # Add service-specific payloads based on OS
        if os_type == "windows" and service_type in service_payloads_windows:
            for p in service_payloads_windows[service_type]:
                if p not in candidates:
                    candidates.append(p)
        elif service_type in service_payloads_unix:
            for p in service_payloads_unix[service_type]:
                if p not in candidates:
                    candidates.append(p)

        # Reorder based on preferred type
        if preferred_type == "reverse":
            candidates.sort(key=lambda x: "reverse" in x.lower(), reverse=True)
        else:  # Default to bind
            candidates.sort(key=lambda x: "bind" in x.lower(), reverse=True)

        return candidates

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
