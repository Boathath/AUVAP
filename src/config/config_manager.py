"""
Configuration management for CVE Pentest Automation CLI.

Loads and validates configuration from JSON files:
- llm_config.json: LLM model settings
- authorized_targets.json: Authorized target systems
- task_config.json: Task workflow settings
"""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from src.utils.logger import logger


class ConfigManager:
    """Singleton configuration manager."""
    
    _instance: Optional['ConfigManager'] = None
    
    def __new__(cls, config_dir: Optional[Path] = None):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self, config_dir: Optional[Path] = None):
        if hasattr(self, '_initialized'):
            return
        
        self._initialized = True
        self.project_root = Path(__file__).parent.parent.parent
        self.config_dir = config_dir if config_dir else self.project_root / "config"
        
        # Load configurations
        self._llm_config: Optional[Dict[str, Any]] = None
        self._target_config: Optional[Dict[str, Any]] = None
        self._task_config: Optional[Dict[str, Any]] = None
        
        self._load_configs()
    
    def _load_configs(self) -> None:
        """Load all configuration files."""
        try:
            self._llm_config = self._load_json("llm_config.json")
            self._target_config = self._load_json("authorized_targets.json")
            self._task_config = self._load_json("task_config.json")
            
            logger.debug("Configuration files loaded successfully")
            self._validate_configs()
        except Exception as e:
            logger.error(f"Failed to load configurations: {e}")
            raise
    
    def _load_json(self, filename: str) -> Dict[str, Any]:
        """Load a JSON configuration file."""
        config_path = self.config_dir / filename
        
        if not config_path.exists():
            raise FileNotFoundError(
                f"Configuration file not found: {config_path}"
            )
        
        try:
            with open(config_path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except json.JSONDecodeError as e:
            raise ValueError(
                f"Invalid JSON in {filename}: {e}"
            )
    
    def _validate_configs(self) -> None:
        """Validate configuration structure and required fields."""
        # Validate LLM config
        if not self._llm_config:
            raise ValueError("LLM configuration is empty")
        
        required_llm_fields = ["default_model", "fallback_models", "models"]
        for field in required_llm_fields:
            if field not in self._llm_config:
                raise ValueError(
                    f"Missing required field in llm_config.json: {field}"
                )
        
        # Validate target config
        if not self._target_config:
            raise ValueError("Target configuration is empty")
        
        if "authorized_targets" not in self._target_config:
            raise ValueError(
                "Missing 'authorized_targets' in authorized_targets.json"
            )
        
        # Validate task config
        if not self._task_config:
            raise ValueError("Task configuration is empty")
        
        if "tasks" not in self._task_config:
            raise ValueError(
                "Missing 'tasks' in task_config.json"
            )
        
        logger.debug("Configuration validation passed")
    
    def get_llm_config(self) -> Dict[str, Any]:
        """Get LLM configuration."""
        if not self._llm_config:
            raise RuntimeError("LLM configuration not loaded")
        return self._llm_config.copy()
    
    def get_safety_config(self) -> Dict[str, Any]:
        """Get safety configuration from LLM config."""
        llm_config = self.get_llm_config()
        return llm_config.get("safety", {})
    
    def get_authorized_targets(self) -> List[str]:
        """Get list of authorized target IPs."""
        if not self._target_config:
            raise RuntimeError("Target configuration not loaded")
        
        targets = self._target_config.get("authorized_targets", [])
        
        # Extract IPs from target objects
        if isinstance(targets, list) and len(targets) > 0:
            if isinstance(targets[0], dict):
                return [t.get("ip") for t in targets if "ip" in t]
            else:
                return targets
        
        return []
    
    def get_task_config(self) -> Dict[str, Any]:
        """Get task configuration."""
        if not self._task_config:
            raise RuntimeError("Task configuration not loaded")
        return self._task_config.copy()
    
    def get_model_config(self, model_name: str) -> Optional[Dict[str, Any]]:
        """Get configuration for a specific model."""
        llm_config = self.get_llm_config()
        models = llm_config.get("models", {})
        return models.get(model_name)
    
    def get_fallback_models(self) -> List[str]:
        """Get ordered list of fallback models."""
        llm_config = self.get_llm_config()
        return llm_config.get("fallback_models", [])
    
    def get_default_model(self) -> str:
        """Get default model name."""
        llm_config = self.get_llm_config()
        return llm_config.get("default_model", "ollama/llama3.1:70b")
    
    def is_target_authorized(self, target_ip: str) -> bool:
        """Check if a target IP is authorized."""
        authorized = self.get_authorized_targets()
        return target_ip in authorized
    
    def reload(self) -> None:
        """Reload all configuration files."""
        logger.info("Reloading configuration files...")
        self._load_configs()
        logger.info("Configuration reloaded successfully")


# Global config instance
config = ConfigManager()
