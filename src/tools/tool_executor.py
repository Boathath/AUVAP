import logging
from typing import List, Dict, Any, Optional
from src.config.config_manager import ConfigManager
from src.models.cve_candidate import CVECandidate
from src.tools.base import ToolResult
from src.tools.nmap_tool import NmapTool
from src.tools.metasploit_tool import MetasploitTool
from src.tools.metasploit_tool_enhanced import MetasploitToolEnhanced
from src.tools.patch_checker import PatchCheckerTool
from src.safety.safety_governor import SafetyGovernor
from src.utils.logger import log_audit_event

class ToolExecutor:
    """Central tool execution coordinator with safety checks"""
    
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
    
    def execute_tool(self, tool_name: str, params: dict, 
                     cve: CVECandidate, force: bool = False) -> ToolResult:
        """Execute tool with safety checks"""
        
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

        # Safety authorization
        authorized, reason = self.safety_governor.authorize_execution(
            cve, tool_name, force=force
        )
        
        if not authorized:
            log_audit_event("execution_blocked", {
                "cve_id": cve.cve_id,
                "target": cve.get_target_string(),
                "tool": tool_name,
                "reason": reason
            })
            
            return ToolResult(
                success=False,
                output="",
                error=f"Execution blocked: {reason}",
                metadata={
                    "execution_time": 0,
                    "tool_name": tool_name
                }
            )
        
        # Execute tool
        result = self.tools[tool_name].execute(**params)
        
        # Log execution
        audit_data = {
            "cve_id": cve.cve_id,
            "target": cve.get_target_string(),
            "tool": tool_name,
            "success": result.success,
            "execution_time": result.metadata.get('execution_time', 0) if result.metadata else 0,
            "authorized": True
        }
        
        if not result.success and result.error:
            audit_data["error"] = result.error
            
        log_audit_event("tool_execution", audit_data)
        
        return result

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
