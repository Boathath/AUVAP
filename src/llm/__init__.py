"""
LLM Integration Module.
"""

from typing import Optional, Dict, Any
from src.llm.llm_manager import LLMManager
from src.rag.rag_manager import RAGManager
from src.models.cve_candidate import CVECandidate
from src.llm.prompts import PromptTemplates

def create_llm_manager(rag_manager: Optional[RAGManager] = None) -> LLMManager:
    """Factory function to create LLMManager."""
    return LLMManager(rag_manager=rag_manager)

def verify_cve_with_llm(
    cve: CVECandidate, 
    llm_manager: LLMManager,
    rag_manager: Optional[RAGManager] = None,
    model_name: Optional[str] = None
) -> Dict[str, Any]:
    """
    High-level function to verify CVE using LLM
    
    Returns:
        Exploitation plan dict
    """
    prompt = PromptTemplates.plan_exploitation(cve)
    
    # Use RAG if available to get context from similar CVEs
    response = llm_manager.call_with_rag(
        prompt=prompt,
        cve_id=cve.cve_id,
        model=model_name,
        json_mode=True,
        rag_manager=rag_manager
    )
    
    return llm_manager.parse_json_response(response)
