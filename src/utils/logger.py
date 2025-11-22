"""
Logging utilities for CVE Pentest Automation CLI.

Provides three logging channels:
- Console: Color-coded interactive output
- File: Detailed logs to logs/cve_pentest.log
- Audit: Security audit trail in JSONL format to logs/exploit_audit.log
"""

import json
import logging
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional, List

# ANSI color codes for console output
class Colors:
    RESET = "\033[0m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    BOLD = "\033[1m"


class ColoredFormatter(logging.Formatter):
    """Custom formatter with color-coded log levels."""
    
    LEVEL_COLORS = {
        logging.DEBUG: Colors.CYAN,
        logging.INFO: Colors.GREEN,
        logging.WARNING: Colors.YELLOW,
        logging.ERROR: Colors.RED,
        logging.CRITICAL: Colors.RED + Colors.BOLD,
    }
    
    def format(self, record: logging.LogRecord) -> str:
        color = self.LEVEL_COLORS.get(record.levelno, Colors.WHITE)
        record.levelname = f"{color}{record.levelname}{Colors.RESET}"
        return super().format(record)


class AuditLogger:
    """Security audit logger for exploit attempts and actions."""
    
    def __init__(self, log_file: Path):
        self.log_file = log_file
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        
    def log(self, event_type: str, data: Dict[str, Any]) -> None:
        """Log an audit event in JSONL format."""
        entry = {
            "timestamp": datetime.utcnow().isoformat(),
            "event_type": event_type,
            **data
        }
        
        with open(self.log_file, "a") as f:
            f.write(json.dumps(entry) + "\n")


class LoggerManager:
    """Manages console, file, and audit logging."""
    
    _instance: Optional['LoggerManager'] = None
    
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self):
        if hasattr(self, '_initialized'):
            return
        
        self._initialized = True
        self.project_root = Path(__file__).parent.parent.parent
        self.logs_dir = self.project_root / "logs"
        self.logs_dir.mkdir(exist_ok=True)
        
        # Setup console logger
        self.console_logger = self._setup_console_logger()
        
        # Setup file logger
        self.file_logger = self._setup_file_logger()
        
        # Setup audit logger
        self.audit_logger = AuditLogger(self.logs_dir / "exploit_audit.log")
    
    def _setup_console_logger(self) -> logging.Logger:
        """Setup color-coded console logger."""
        logger = logging.getLogger("cve_pentest.console")
        logger.setLevel(logging.INFO)
        
        # Remove existing handlers
        logger.handlers.clear()
        
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(logging.INFO)
        
        formatter = ColoredFormatter(
            fmt="%(levelname)s: %(message)s"
        )
        console_handler.setFormatter(formatter)
        
        logger.addHandler(console_handler)
        logger.propagate = False
        
        return logger
    
    def _setup_file_logger(self) -> logging.Logger:
        """Setup detailed file logger."""
        logger = logging.getLogger("cve_pentest.file")
        logger.setLevel(logging.DEBUG)
        
        # Remove existing handlers
        logger.handlers.clear()
        
        file_handler = logging.FileHandler(
            self.logs_dir / "cve_pentest.log",
            mode="a",
            encoding="utf-8"
        )
        file_handler.setLevel(logging.DEBUG)
        
        formatter = logging.Formatter(
            fmt="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S"
        )
        file_handler.setFormatter(formatter)
        
        logger.addHandler(file_handler)
        logger.propagate = False
        
        return logger
    
    def info(self, message: str, **kwargs) -> None:
        """Log info message to console and file."""
        self.console_logger.info(message, **kwargs)
        self.file_logger.info(message, **kwargs)
    
    def warning(self, message: str, **kwargs) -> None:
        """Log warning message to console and file."""
        self.console_logger.warning(message, **kwargs)
        self.file_logger.warning(message, **kwargs)
    
    def error(self, message: str, **kwargs) -> None:
        """Log error message to console and file."""
        # Forward any kwargs (including exc_info) to the underlying loggers
        self.console_logger.error(message, **kwargs)
        self.file_logger.error(message, **kwargs)
    
    def exception(self, message: str, **kwargs) -> None:
        """Log an exception with stack trace to file and console."""
        # Ensure the file logger captures the full traceback
        self.console_logger.error(message, exc_info=True, **kwargs)
        self.file_logger.exception(message, **kwargs)
    
    def debug(self, message: str, **kwargs) -> None:
        """Log debug message to file only."""
        self.file_logger.debug(message, **kwargs)
    
    def critical(self, message: str, **kwargs) -> None:
        """Log critical message to console and file."""
        self.console_logger.critical(message, **kwargs)
        self.file_logger.critical(message, **kwargs)
    
    def audit(self, event_type: str, data: Dict[str, Any], **kwargs) -> None:
        """Log security audit event."""
        self.audit_logger.log(event_type, data)
        # Also record a short entry in the main log file
        self.file_logger.info(f"AUDIT: {event_type} - {data}", **kwargs)


# Global logger instance
logger = LoggerManager()

def setup_logging(level: str = "INFO"):
    """Configure logging level."""
    manager = LoggerManager()
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    manager.console_logger.setLevel(numeric_level)
    for handler in manager.console_logger.handlers:
        handler.setLevel(numeric_level)

AUDIT_LOG_FILE = Path(__file__).parent.parent.parent / "logs/exploit_audit.log"

def log_audit_event(event_type: str, data: dict):
    """
    Log audit event in JSONL format (append-only)
    
    Args:
        event_type: Event type (execution, safety_bypass, manual_approval, etc.)
        data: Event data dictionary
    """
    # Ensure logs directory exists
    AUDIT_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    
    # Create audit entry
    entry = {
        "timestamp": datetime.now().isoformat(),
        "event_type": event_type,
        **data
    }
    
    # Append to audit log (JSONL format)
    with open(AUDIT_LOG_FILE, 'a') as f:
        f.write(json.dumps(entry) + '\n')
    
    # Also log to regular logger
    logger = logging.getLogger('audit')
    logger.info(f"[AUDIT] {event_type}: {data}")

def read_audit_log(filter_type: Optional[str] = None,
                  start_time: Optional[datetime] = None,
                  end_time: Optional[datetime] = None) -> List[dict]:
    """
    Read and filter audit log entries
    
    Args:
        filter_type: Filter by event type
        start_time: Filter entries after this time
        end_time: Filter entries before this time
    
    Returns:
        List of audit entries
    """
    if not AUDIT_LOG_FILE.exists():
        return []
    
    entries = []
    with open(AUDIT_LOG_FILE, 'r') as f:
        for line in f:
            try:
                entry = json.loads(line.strip())
                
                # Apply filters
                if filter_type and entry.get('event_type') != filter_type:
                    continue
                
                entry_time = datetime.fromisoformat(entry['timestamp'])
                if start_time and entry_time < start_time:
                    continue
                if end_time and entry_time > end_time:
                    continue
                
                entries.append(entry)
            except json.JSONDecodeError:
                continue
    
    return entries
