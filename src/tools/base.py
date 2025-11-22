"""
Base classes for tools used in CVE exploitation workflow.

All tools (nmap, metasploit, etc.) inherit from the Tool base class.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Dict, List, Optional


@dataclass
class ToolResult:
    """Standardized result from tool execution."""
    
    success: bool
    output: str
    error: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = None
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert result to dictionary."""
        return {
            "success": self.success,
            "output": self.output,
            "error": self.error,
            "metadata": self.metadata or {}
        }


class Tool(ABC):
    """Abstract base class for all pentest tools."""
    
    def __init__(self, name: str, description: str):
        self.name = name
        self.description = description
        self.requires_authorization = True
    
    @abstractmethod
    def execute(self, **kwargs: Any) -> ToolResult:
        """
        Execute the tool with given parameters.
        
        Args:
            **kwargs: Tool-specific parameters
            
        Returns:
            ToolResult with execution outcome
        """
        pass
    
    @abstractmethod
    def validate_params(self, **kwargs: Any) -> bool:
        """
        Validate parameters before execution.
        
        Args:
            **kwargs: Tool-specific parameters
            
        Returns:
            True if parameters are valid
        """
        pass
    
    def get_name(self) -> str:
        """Get tool name."""
        return self.name
    
    def get_description(self) -> str:
        """Get tool description."""
        return self.description
    
    def requires_target_authorization(self) -> bool:
        """Check if tool requires target authorization."""
        return self.requires_authorization
