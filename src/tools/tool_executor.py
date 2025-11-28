import logging
import time
from typing import List, Dict, Any, Optional, Tuple
from src.config.config_manager import ConfigManager
from src.models.cve_candidate import CVECandidate
from src.tools.base import ToolResult
from src.tools.nmap_tool import NmapTool
from src.tools.metasploit_tool import MetasploitTool
from src.tools.metasploit_tool_enhanced import MetasploitToolEnhanced
from src.tools.patch_checker import PatchCheckerTool
from src.safety.safety_governor import SafetyGovernor
from src.safety.rate_limiter import RateLimitStatus
from src.utils.logger import log_audit_event
from src.utils.connectivity import check_host_reachable


class ToolExecutor:
    """Central tool execution coordinator with safety checks and adaptive rate limiting"""
    
    # Cache for connectivity check results to avoid repeated checks
    _connectivity_cache: Dict[str, Tuple[bool, float]] = {}
    _cache_ttl: float = 60.0  # Cache TTL in seconds
    
    def __init__(self, config_manager: ConfigManager, safety_governor: Optional[SafetyGovernor] = None):
        self.config = config_manager
        self.logger = logging.getLogger(__name__)
        self.safety_governor = safety_governor or SafetyGovernor(config_manager)
        
        # Initialize tools
        self.tools = {
            'nmap_scan': NmapTool(),
            'metasploit_exploit': MetasploitToolEnhanced(),
            'patch_check': PatchCheckerTool()
        }
        
        # Store Nmap tool for NSE script suggestions
        self.nmap_tool = self.tools['nmap_scan']
    
    def _check_target_connectivity(
        self,
        target: str,
        port: Optional[int] = None,
        timeout: float = 5.0
    ) -> Tuple[bool, Optional[str]]:
        """
        Check if target is reachable before executing tool.
        
        Uses caching to avoid repeated connectivity checks for the same target.
        
        Args:
            target: Target IP or hostname
            port: Optional port to check
            timeout: Connection timeout
            
        Returns:
            Tuple of (is_reachable, error_message)
        """
        cache_key = f"{target}:{port or 'any'}"
        current_time = time.time()
        
        # Check cache
        if cache_key in self._connectivity_cache:
            is_reachable, cache_time = self._connectivity_cache[cache_key]
            if current_time - cache_time < self._cache_ttl:
                self.logger.debug(f"Connectivity cache hit for {cache_key}: {is_reachable}")
                if is_reachable:
                    return True, None
                else:
                    return False, f"Target {target} unreachable (cached result)"
        
        # Perform connectivity check
        result = check_host_reachable(target, port, timeout)
        
        # Update cache
        self._connectivity_cache[cache_key] = (result.reachable, current_time)
        
        if result.reachable:
            self.logger.debug(
                f"Target {target} is reachable via {result.method} "
                f"(latency: {result.latency_ms:.1f}ms)" if result.latency_ms else
                f"Target {target} is reachable via {result.method}"
            )
            return True, None
        else:
            self.logger.warning(f"Target {target} is not reachable: {result.error}")
            return False, result.error
    
    def execute_tool(self, tool_name: str, params: dict, 
                     cve: CVECandidate, force: bool = False,
                     check_connectivity: bool = True) -> ToolResult:
        """
        Execute tool with safety checks and adaptive rate limiting.
        
        Records results back to the rate limiter for adaptive learning.
        For automatic retry on rate limits, use execute_with_retry() instead.
        
        Args:
            tool_name: Name of the tool to execute
            params: Tool parameters
            cve: CVE candidate being tested
            force: Bypass safety checks
            check_connectivity: Whether to verify target connectivity first
        """
        
        # Verify tool exists
        if tool_name not in self.tools:
            return ToolResult(
                success=False,
                output="",
                error=f"Unknown tool: {tool_name}",
                metadata={
                    "execution_time": 0,
                    "tool_name": tool_name
                }
            )
        
        # Check target connectivity before attempting tool execution
        if check_connectivity and cve.target:
            port = None
            if cve.port:
                try:
                    port = int(cve.port)
                except (ValueError, TypeError):
                    pass
            
            is_reachable, error = self._check_target_connectivity(
                cve.target, port, timeout=5.0
            )
            
            if not is_reachable:
                self.logger.warning(
                    f"Target {cve.target} unreachable, skipping {tool_name}"
                )
                log_audit_event("target_unreachable", {
                    "cve_id": cve.cve_id,
                    "target": cve.get_target_string(),
                    "tool": tool_name,
                    "error": error
                })
                return ToolResult(
                    success=False,
                    output="",
                    error=f"Target unreachable: {error}",
                    metadata={
                        "execution_time": 0,
                        "tool_name": tool_name,
                        "target_unreachable": True
                    }
                )
        
        # Special check for Metasploit tool availability
        if tool_name == 'metasploit_exploit':
            metasploit_tool = self.tools[tool_name]
            availability_check = metasploit_tool.check_availability()
            if not availability_check.success:
                self.logger.error(f"Metasploit not available: {availability_check.error}")
                log_audit_event("tool_unavailable", {
                    "cve_id": cve.cve_id,
                    "target": cve.get_target_string(),
                    "tool": tool_name,
                    "reason": availability_check.error
                })
                return availability_check

        # Safety authorization (includes adaptive rate limiting)
        authorized, reason = self.safety_governor.authorize_execution(
            cve, tool_name, force=force
        )
        
        if not authorized:
            # Check if this is a rate limit issue that can be waited out
            wait_time = self.safety_governor.rate_limiter.get_wait_time(cve.target)
            
            log_audit_event("execution_blocked", {
                "cve_id": cve.cve_id,
                "target": cve.get_target_string(),
                "tool": tool_name,
                "reason": reason,
                "wait_time": wait_time,
                "rate_limit_stats": self.safety_governor.get_rate_limit_stats(cve.target)
            })
            
            return ToolResult(
                success=False,
                output="",
                error=f"Execution blocked: {reason}",
                metadata={
                    "execution_time": 0,
                    "tool_name": tool_name,
                    "wait_time": wait_time,
                    "can_retry": wait_time > 0
                }
            )
        
        # Execute tool and measure time
        start_time = time.time()
        result = self.tools[tool_name].execute(**params)
        execution_time = time.time() - start_time
        
        # Record result to adaptive rate limiter for learning
        rate_status = self.safety_governor.record_exploit_result(
            target=cve.target,
            success=result.success,
            response_time=execution_time,
            error_message=result.error
        )
        
        # Add rate limit status to metadata
        if result.metadata is None:
            result.metadata = {}
        result.metadata["rate_limit_status"] = rate_status.value
        result.metadata["execution_time"] = execution_time
        
        # Log execution
        audit_data = {
            "cve_id": cve.cve_id,
            "target": cve.get_target_string(),
            "tool": tool_name,
            "success": result.success,
            "execution_time": execution_time,
            "authorized": True,
            "rate_limit_status": rate_status.value
        }
        
        if not result.success and result.error:
            audit_data["error"] = result.error
            
        log_audit_event("tool_execution", audit_data)
        
        return result
    
    def execute_with_retry(
        self,
        tool_name: str,
        params: dict,
        cve: CVECandidate,
        force: bool = False,
        max_retries: Optional[int] = None
    ) -> ToolResult:
        """
        Execute tool with automatic retry on rate limits.
        
        This method automatically handles:
        - Rate limit detection and backoff
        - Exponential retry delays
        - Learning from target responses
        
        Args:
            tool_name: Name of the tool to execute
            params: Tool parameters
            cve: CVE candidate being tested
            force: Whether to bypass safety checks
            max_retries: Override default max retries
            
        Returns:
            ToolResult from execution
        """
        # Verify tool exists
        if tool_name not in self.tools:
            return ToolResult(
                success=False,
                output="",
                error=f"Unknown tool: {tool_name}",
                metadata={"execution_time": 0, "tool_name": tool_name}
            )
        
        # Create operation wrapper
        def operation():
            # Check Metasploit availability first
            if tool_name == 'metasploit_exploit':
                availability_check = self.tools[tool_name].check_availability()
                if not availability_check.success:
                    raise RuntimeError(f"Metasploit not available: {availability_check.error}")
            
            return self.tools[tool_name].execute(**params)
        
        # Use safety governor's execute_with_retry
        success, result, message = self.safety_governor.execute_with_retry(
            cve=cve,
            operation=operation,
            tool_name=tool_name,
            force=force
        )
        
        if success and result:
            # Result is from successful execution
            if hasattr(result, 'success'):  # It's a ToolResult
                if result.metadata is None:
                    result.metadata = {}
                result.metadata["retry_message"] = message
                return result
            else:
                # Wrap result in ToolResult
                return ToolResult(
                    success=True,
                    output=str(result),
                    error=None,
                    metadata={"retry_message": message, "tool_name": tool_name}
                )
        else:
            # Execution failed
            return ToolResult(
                success=False,
                output="",
                error=message,
                metadata={
                    "execution_time": 0,
                    "tool_name": tool_name,
                    "retry_exhausted": True
                }
            )

    def get_tool(self, tool_name: str) -> Optional[Any]:
        """Get direct access to a tool instance"""
        return self.tools.get(tool_name)
    
    def get_available_tools(self) -> List[str]:
        """Return list of available tool names"""
        return list(self.tools.keys())
    
    def suggest_nse_scripts(self, service: str, port: str) -> List[str]:
        """Suggest NSE scripts for a service and port"""
        return self.nmap_tool.suggest_scripts_for_service(service, port)
    
    def get_nse_script_info(self) -> Dict[str, List[str]]:
        """Get available NSE scripts and categories"""
        return self.nmap_tool.get_available_scripts()
