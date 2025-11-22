"""
LLM Session Manager for stateful interactions.
"""

import logging
from typing import Dict, List, Optional
from src.llm.llm_manager import LLMManager

class LLMSessionManager:
    """Manage stateful LLM conversations"""
    
    def __init__(self, llm_manager: LLMManager):
        self.llm_manager = llm_manager
        self.sessions = {}  # cve_id -> message history
        self.logger = logging.getLogger(__name__)
    
    def start_session(self, cve_id: str):
        """Start a new stateful session for a CVE"""
        self.sessions[cve_id] = []
        self.logger.info(f"Started session for {cve_id}")
    
    def add_message(self, cve_id: str, role: str, content: str):
        """Add message to session history"""
        if cve_id not in self.sessions:
            self.start_session(cve_id)
        
        self.sessions[cve_id].append({
            "role": role,
            "content": content
        })
    
    def call_with_history(self, cve_id: str, user_message: str,
                         model_name: Optional[str] = None) -> str:
        """Call LLM with conversation history"""
        if cve_id not in self.sessions:
            self.start_session(cve_id)
        
        # Add user message to history
        self.add_message(cve_id, "user", user_message)
        
        # Get provider and call with history
        # Note: LLMManager.call_with_history takes messages list
        response = self.llm_manager.call_with_history(
            messages=self.sessions[cve_id],
            model=model_name
        )
        
        # Add assistant response to history
        if response:
            self.add_message(cve_id, "assistant", response)
        
        return response
    
    def clear_session(self, cve_id: str):
        """Clear session history"""
        if cve_id in self.sessions:
            del self.sessions[cve_id]
            self.logger.info(f"Cleared session for {cve_id}")
