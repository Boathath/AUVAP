"""
Module Info Provider for Metasploit Integration.

This module provides intelligent module discovery and option querying,
enabling the LLM to make informed decisions about exploit selection
by providing actual module requirements, compatible payloads, and options.

Key Features:
- Queries Metasploit for module metadata (options, payloads, targets)
- Validates LLM-selected options against actual module requirements
- Provides structured module info for LLM prompt construction
- Caches module info to avoid repeated RPC calls
"""

import logging
import time
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, field


@dataclass
class ModuleOption:
    """Represents a Metasploit module option."""

    name: str
    type: str
    required: bool
    default: Any
    description: str
    enums: List[str] = field(default_factory=list)


@dataclass
class ModuleInfo:
    """Complete information about a Metasploit module."""

    name: str
    full_path: str
    description: str
    rank: str
    platforms: List[str]
    architectures: List[str]
    targets: List[Dict[str, Any]]
    default_target: int
    options: Dict[str, ModuleOption]
    required_options: List[str]
    compatible_payloads: List[str]
    references: List[str]
    authors: List[str]
    is_available: bool = True
    error_message: str = ""


class ModuleInfoProvider:
    """
    Provides detailed Metasploit module information for intelligent exploit selection.

    This class queries Metasploit RPC to get actual module data, enabling:
    - LLM to see what options a module requires
    - Validation of LLM-selected parameters
    - Automatic payload selection based on compatibility
    - Prevention of "Unknown datastore option" errors
    """

    # Cache expiry in seconds
    CACHE_EXPIRY = 300  # 5 minutes

    def __init__(self, msf_client=None):
        """
        Initialize ModuleInfoProvider.

        Args:
            msf_client: Metasploit RPC client instance
        """
        self.msf_client = msf_client
        self.logger = logging.getLogger(__name__)
        self._module_cache: Dict[str, Tuple[ModuleInfo, float]] = {}
        self._search_cache: Dict[str, Tuple[List[Dict], float]] = {}

    def set_client(self, msf_client) -> None:
        """Set or update the Metasploit RPC client."""
        self.msf_client = msf_client
        self._module_cache.clear()
        self._search_cache.clear()

    def search_modules_for_cve(
        self, cve_id: str, max_results: int = 10
    ) -> List[Dict[str, Any]]:
        """
        Search for modules related to a CVE with detailed info.

        Args:
            cve_id: CVE identifier (e.g., "CVE-2017-0144")
            max_results: Maximum number of results to return

        Returns:
            List of module info dictionaries with options and payloads
        """
        # Check cache
        cache_key = f"search_{cve_id}"
        if cache_key in self._search_cache:
            cached, timestamp = self._search_cache[cache_key]
            if time.time() - timestamp < self.CACHE_EXPIRY:
                return cached

        results = []

        if not self.msf_client:
            self.logger.warning("No Metasploit client available for module search")
            return results

        try:
            # Search for modules
            raw_modules = self._search_modules(cve_id)

            # Get detailed info for each module
            for mod in raw_modules[:max_results]:
                module_path = mod.get("name", mod.get("fullname", ""))
                if not module_path:
                    continue

                # Get detailed module info
                info = self.get_module_info(module_path)
                if info and info.is_available:
                    results.append(self._module_info_to_dict(info))

            # Cache results
            self._search_cache[cache_key] = (results, time.time())

        except Exception as e:
            self.logger.error(f"Failed to search modules for {cve_id}: {e}")

        return results

    def get_module_info(self, module_path: str) -> Optional[ModuleInfo]:
        """
        Get detailed information about a specific module.

        Args:
            module_path: Full module path (e.g., "exploit/windows/smb/ms17_010_eternalblue")

        Returns:
            ModuleInfo object with complete module details
        """
        # Check cache
        if module_path in self._module_cache:
            cached, timestamp = self._module_cache[module_path]
            if time.time() - timestamp < self.CACHE_EXPIRY:
                return cached

        if not self.msf_client:
            self.logger.warning("No Metasploit client available")
            return None

        try:
            # Determine module type
            module_type = self._get_module_type(module_path)

            # Check if module exists first via RPC call
            # This prevents pymetasploit3 from raising TypeError on invalid modules
            try:
                info_check = self.msf_client.call(
                    "module.info", [module_type, module_path]
                )
                if isinstance(info_check, dict) and info_check.get("error"):
                    self.logger.warning(
                        f"Module {module_path} not found: {info_check.get('error_message', 'Unknown error')}"
                    )
                    return ModuleInfo(
                        name=module_path.split("/")[-1],
                        full_path=module_path,
                        description="",
                        rank="unknown",
                        platforms=[],
                        architectures=[],
                        targets=[],
                        default_target=0,
                        options={},
                        required_options=[],
                        compatible_payloads=[],
                        references=[],
                        authors=[],
                        is_available=False,
                        error_message=f"Module {module_path} not found in Metasploit",
                    )
            except Exception as check_err:
                self.logger.debug(f"Module existence check failed: {check_err}")

            # Load the module
            module = self.msf_client.modules.use(module_type, module_path)

            # Check if module loaded successfully
            # pymetasploit3 returns False/None for invalid modules
            if module is False or module is None:
                self.logger.warning(f"Module {module_path} does not exist or failed to load")
                return ModuleInfo(
                    name=module_path.split("/")[-1],
                    full_path=module_path,
                    description="",
                    rank="unknown",
                    platforms=[],
                    architectures=[],
                    targets=[],
                    default_target=0,
                    options={},
                    required_options=[],
                    compatible_payloads=[],
                    references=[],
                    authors=[],
                    is_available=False,
                    error_message=f"Module {module_path} not found in Metasploit",
                )

            # Get module info
            info = self._extract_module_info(module, module_path, module_type)

            # Get compatible payloads
            if module_type == "exploit":
                info.compatible_payloads = self._get_compatible_payloads(module_path)

            # Cache the result
            self._module_cache[module_path] = (info, time.time())

            return info

        except Exception as e:
            self.logger.error(f"Failed to get module info for {module_path}: {e}")
            return ModuleInfo(
                name=module_path.split("/")[-1],
                full_path=module_path,
                description="",
                rank="unknown",
                platforms=[],
                architectures=[],
                targets=[],
                default_target=0,
                options={},
                required_options=[],
                compatible_payloads=[],
                references=[],
                authors=[],
                is_available=False,
                error_message=str(e),
            )

    def validate_module_options(
        self, module_path: str, provided_options: Dict[str, Any]
    ) -> Tuple[bool, List[str], Dict[str, Any]]:
        """
        Validate provided options against module requirements.

        Args:
            module_path: Module path
            provided_options: Options provided by LLM

        Returns:
            Tuple of (is_valid, error_messages, corrected_options)
        """
        errors = []
        corrected = dict(provided_options)

        info = self.get_module_info(module_path)
        if not info or not info.is_available:
            return False, [f"Module {module_path} not available"], corrected

        valid_option_names = set(info.options.keys())

        # Reserved keys are tool control parameters that should not be validated
        # against Metasploit module options. These are used by the pipeline/tool
        # layer and mapped to appropriate Metasploit options during execution.
        reserved_keys = {
            "module",           # Module path - used by tool executor
            "target",           # Target IP - mapped to RHOSTS
            "port",             # Target port - mapped to RPORT
            "payload",          # Payload selection - handled separately
            "lhost",            # Local host - mapped to LHOST
            "lport",            # Local port - mapped to LPORT
            "service",          # Service hint for payload selection
            "rationale",        # LLM reasoning - not sent to Metasploit
            "expected_result",  # LLM prediction - not sent to Metasploit
            "tool",             # Tool name - used by executor
            "force_exploit",    # ForceExploit flag - mapped to ForceExploit
        }

        # Check for unknown options
        for opt_name in list(provided_options.keys()):
            # Skip validation for reserved keys - they are handled by the tool layer
            if opt_name.lower() in {k.lower() for k in reserved_keys}:
                continue

            # Case-insensitive match
            matched = False
            for valid_name in valid_option_names:
                if opt_name.lower() == valid_name.lower():
                    matched = True
                    # Use correct case
                    if opt_name != valid_name:
                        corrected[valid_name] = corrected.pop(opt_name)
                    break

            if not matched:
                errors.append(
                    f"Unknown option '{opt_name}' - module does not support this option"
                )
                del corrected[opt_name]

        # Check for missing required options
        for req_opt in info.required_options:
            if req_opt.upper() not in [k.upper() for k in corrected.keys()]:
                # Check if we can provide a default
                if req_opt in info.options and info.options[req_opt].default:
                    corrected[req_opt] = info.options[req_opt].default
                else:
                    errors.append(f"Required option '{req_opt}' is missing")

        is_valid = len([e for e in errors if "Required" in e]) == 0

        return is_valid, errors, corrected

    def get_best_payload_for_module(
        self,
        module_path: str,
        target_platform: str = "",
        prefer_bind: bool = True,
        target_ip: str = "",
    ) -> Optional[str]:
        """
        Get the best compatible payload for a module.

        Args:
            module_path: Module path
            target_platform: Target platform hint (unix, windows, etc.)
            prefer_bind: Prefer bind shells over reverse shells
            target_ip: Target IP address (used to filter cloud payloads for local targets)

        Returns:
            Best payload path or None
        """
        info = self.get_module_info(module_path)
        if not info or not info.compatible_payloads:
            return None

        payloads = info.compatible_payloads

        # Determine if target is a private/local IP (RFC1918)
        is_private_target = self._is_private_ip(target_ip) if target_ip else True

        # Cloud-specific payload keywords to filter for local targets
        cloud_keywords = [
            "aws",
            "azure",
            "gcp",
            "cloud",
            "instance_connect",
            "ec2",
            "lambda",
            "s3",
        ]

        # Score payloads
        scored = []
        for payload in payloads:
            payload_lower = payload.lower()

            # Filter out cloud-specific payloads for local/private targets
            # AWS payloads (like cmd/unix/bind_aws_instance_connect) require AWS
            # metadata services and will fail on local VMs or non-AWS targets
            if is_private_target:
                if any(cloud in payload_lower for cloud in cloud_keywords):
                    self.logger.debug(
                        f"Skipping cloud payload '{payload}' for private target"
                    )
                    continue

            score = 0

            # Platform match
            if target_platform:
                if target_platform.lower() in payload_lower:
                    score += 50
            else:
                # Default: prefer cmd/unix for flexibility
                if "cmd/unix" in payload_lower:
                    score += 40
                elif "linux" in payload_lower:
                    score += 30

            # Connection type preference
            if prefer_bind:
                if "bind" in payload_lower:
                    score += 30
                elif "reverse" in payload_lower:
                    score += 10
            else:
                if "reverse" in payload_lower:
                    score += 30
                elif "bind" in payload_lower:
                    score += 10

            # Payload type preference
            if "meterpreter" in payload_lower:
                score += 20
            elif "shell" in payload_lower:
                score += 15
            elif "interact" in payload_lower:
                score += 10

            scored.append((payload, score))

        # Sort by score
        scored.sort(key=lambda x: x[1], reverse=True)

        return scored[0][0] if scored else None

    def _is_private_ip(self, ip_str: str) -> bool:
        """
        Check if an IP address is a private/local address (RFC1918).

        Private IP ranges:
        - 10.0.0.0/8
        - 172.16.0.0/12
        - 192.168.0.0/16
        - 127.0.0.0/8 (loopback)

        Args:
            ip_str: IP address string

        Returns:
            True if private/local, False otherwise
        """
        if not ip_str:
            return True  # Assume private if not specified

        try:
            parts = ip_str.split(".")
            if len(parts) != 4:
                return True  # Invalid format, assume private for safety

            first = int(parts[0])
            second = int(parts[1])

            # 10.0.0.0/8
            if first == 10:
                return True
            # 172.16.0.0/12 (172.16.x.x - 172.31.x.x)
            if first == 172 and 16 <= second <= 31:
                return True
            # 192.168.0.0/16
            if first == 192 and second == 168:
                return True
            # 127.0.0.0/8 (loopback)
            if first == 127:
                return True

            return False
        except (ValueError, IndexError):
            return True  # Assume private on parse error

    def format_module_info_for_llm(
        self, module_path: str, include_all_options: bool = False
    ) -> str:
        """
        Format module information for inclusion in LLM prompts.

        Args:
            module_path: Module path
            include_all_options: Include all options or just required/important ones

        Returns:
            Formatted string for LLM consumption
        """
        info = self.get_module_info(module_path)
        if not info:
            return f"Module '{module_path}' information not available."

        if not info.is_available:
            return f"Module '{module_path}' could not be loaded: {info.error_message}"

        lines = [
            f"MODULE: {info.full_path}",
            f"Description: {info.description[:200]}..." if len(info.description) > 200 else f"Description: {info.description}",
            f"Rank: {info.rank}",
        ]

        if info.platforms:
            lines.append(f"Platforms: {', '.join(info.platforms[:5])}")

        if info.targets:
            target_names = [t.get("name", str(t)) for t in info.targets[:5]]
            lines.append(f"Targets: {', '.join(target_names)}")

        # Required options
        if info.required_options:
            lines.append("\nREQUIRED OPTIONS:")
            for opt_name in info.required_options:
                opt = info.options.get(opt_name)
                if opt:
                    lines.append(
                        f"  - {opt_name} ({opt.type}): {opt.description[:80]}"
                    )

        # Important optional options
        important_opts = ["PAYLOAD", "LHOST", "LPORT", "SRVHOST", "TARGETURI", "SSL"]
        opt_lines = []
        for opt_name in important_opts:
            if opt_name in info.options and opt_name not in info.required_options:
                opt = info.options[opt_name]
                default_str = f" [default: {opt.default}]" if opt.default else ""
                opt_lines.append(f"  - {opt_name}{default_str}: {opt.description[:60]}")

        if opt_lines:
            lines.append("\nIMPORTANT OPTIONAL OPTIONS:")
            lines.extend(opt_lines)

        # Safety options that exist in this module
        safety_opts = ["ForceExploit", "DefangedMode", "AutoCheck"]
        safety_found = [o for o in safety_opts if o in info.options]
        if safety_found:
            lines.append(f"\nSAFETY OPTIONS AVAILABLE: {', '.join(safety_found)}")

        # Compatible payloads
        if info.compatible_payloads:
            top_payloads = info.compatible_payloads[:10]
            lines.append(f"\nCOMPATIBLE PAYLOADS ({len(info.compatible_payloads)} total):")
            for payload in top_payloads:
                lines.append(f"  - {payload}")

        return "\n".join(lines)

    def get_module_options_dict(self, module_path: str) -> Dict[str, Any]:
        """
        Get module options as a dictionary for programmatic use.

        Args:
            module_path: Module path

        Returns:
            Dictionary of option names to option details
        """
        info = self.get_module_info(module_path)
        if not info:
            return {}

        return {
            name: {
                "type": opt.type,
                "required": opt.required,
                "default": opt.default,
                "description": opt.description,
                "enums": opt.enums,
            }
            for name, opt in info.options.items()
        }

    def _search_modules(self, query: str) -> List[Dict]:
        """Internal method to search modules."""
        try:
            # Try pymetasploit3's search
            if hasattr(self.msf_client, "modules"):
                if hasattr(self.msf_client.modules, "search"):
                    results = self.msf_client.modules.search(query)
                    if results:
                        return [
                            {"name": r.get("fullname", ""), "description": r.get("name", "")}
                            for r in results
                        ]

            # Try RPC call
            try:
                result = self.msf_client.call("module.search", [query])
                if isinstance(result, dict) and "modules" in result:
                    return result["modules"]
                if isinstance(result, list):
                    return result
            except Exception:
                pass

            return []

        except Exception as e:
            self.logger.debug(f"Module search failed: {e}")
            return []

    def _get_module_type(self, module_path: str) -> str:
        """Determine module type from path."""
        if module_path.startswith("exploit/"):
            return "exploit"
        elif module_path.startswith("auxiliary/"):
            return "auxiliary"
        elif module_path.startswith("post/"):
            return "post"
        elif module_path.startswith("payload/"):
            return "payload"
        elif module_path.startswith("encoder/"):
            return "encoder"
        elif module_path.startswith("nop/"):
            return "nop"
        else:
            # Default to exploit
            return "exploit"

    def _extract_module_info(
        self, module, module_path: str, module_type: str
    ) -> ModuleInfo:
        """Extract information from a loaded module."""
        options = {}
        required_options = []

        # Get options
        try:
            if hasattr(module, "options"):
                raw_options = module.options
                if isinstance(raw_options, dict):
                    for name, details in raw_options.items():
                        if isinstance(details, dict):
                            opt = ModuleOption(
                                name=name,
                                type=details.get("type", "string"),
                                required=details.get("required", False),
                                default=details.get("default"),
                                description=details.get("desc", ""),
                                enums=details.get("enums", []),
                            )
                            options[name] = opt
                            if opt.required:
                                required_options.append(name)
                        else:
                            # Simple option format
                            options[name] = ModuleOption(
                                name=name,
                                type="string",
                                required=False,
                                default=None,
                                description="",
                            )
                elif isinstance(raw_options, list):
                    for name in raw_options:
                        options[name] = ModuleOption(
                            name=name,
                            type="string",
                            required=False,
                            default=None,
                            description="",
                        )
        except Exception as e:
            self.logger.debug(f"Failed to extract options: {e}")

        # Get module info dict
        info_dict = {}
        try:
            if hasattr(module, "info"):
                info_dict = module.info if isinstance(module.info, dict) else {}
        except Exception:
            pass

        # Get targets
        targets = []
        default_target = 0
        try:
            if hasattr(module, "targets"):
                raw_targets = module.targets
                if isinstance(raw_targets, list):
                    for i, t in enumerate(raw_targets):
                        if isinstance(t, dict):
                            targets.append(t)
                        elif isinstance(t, (list, tuple)) and len(t) >= 2:
                            targets.append({"index": i, "name": t[0], "info": t[1] if len(t) > 1 else {}})
                        else:
                            targets.append({"index": i, "name": str(t)})
            if hasattr(module, "default_target"):
                default_target = module.default_target or 0
        except Exception as e:
            self.logger.debug(f"Failed to extract targets: {e}")

        return ModuleInfo(
            name=module_path.split("/")[-1],
            full_path=module_path,
            description=info_dict.get("description", info_dict.get("name", "")),
            rank=info_dict.get("rank", "unknown"),
            platforms=info_dict.get("platform", []),
            architectures=info_dict.get("arch", []),
            targets=targets,
            default_target=default_target,
            options=options,
            required_options=required_options,
            compatible_payloads=[],
            references=info_dict.get("references", []),
            authors=info_dict.get("authors", []),
            is_available=True,
        )

    def _get_compatible_payloads(self, module_path: str) -> List[str]:
        """Get compatible payloads for an exploit module."""
        try:
            # Try RPC call first
            try:
                result = self.msf_client.call(
                    "module.compatible_payloads", [module_path]
                )
                if isinstance(result, dict) and "payloads" in result:
                    return result["payloads"]
            except Exception:
                pass

            # Try loading module and getting payloads
            module = self.msf_client.modules.use("exploit", module_path)
            if hasattr(module, "payloads"):
                payloads = module.payloads
                if isinstance(payloads, list):
                    return payloads

            return []

        except Exception as e:
            self.logger.debug(f"Failed to get compatible payloads: {e}")
            return []

    def _module_info_to_dict(self, info: ModuleInfo) -> Dict[str, Any]:
        """Convert ModuleInfo to dictionary for JSON serialization."""
        return {
            "name": info.name,
            "full_path": info.full_path,
            "description": info.description,
            "rank": info.rank,
            "platforms": info.platforms,
            "targets": info.targets[:5],  # Limit for readability
            "required_options": info.required_options,
            "compatible_payloads": info.compatible_payloads[:10],
            "option_names": list(info.options.keys()),
            "has_force_exploit": "ForceExploit" in info.options,
            "has_defanged_mode": "DefangedMode" in info.options,
        }
