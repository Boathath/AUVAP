"""
LLM Integration Module.

Provides:
- LLMManager for unified LLM access via LiteLLM
- Chain of Thought (CoT) reasoning for improved decision quality
- Prompt templates for penetration testing tasks
"""

from typing import Optional, Dict, Any, Tuple
from src.llm.llm_manager import LLMManager
from src.rag.rag_manager import RAGManager
from src.models.cve_candidate import CVECandidate
from src.llm.prompts import PromptTemplates
from src.llm.chain_of_thought import (
    ChainOfThoughtPrompts,
    ChainOfThoughtParser,
    ChainOfThoughtReasoner,
    ReasoningChain,
    ReasoningStep,
    ReasoningStrategy,
)


def create_llm_manager(rag_manager: Optional[RAGManager] = None) -> LLMManager:
    """Factory function to create LLMManager."""
    return LLMManager(rag_manager=rag_manager)


def verify_cve_with_llm(
    cve: CVECandidate, 
    llm_manager: LLMManager,
    rag_manager: Optional[RAGManager] = None,
    model_name: Optional[str] = None,
    use_cot: bool = False,
) -> Dict[str, Any]:
    """
    High-level function to verify CVE using LLM.
    
    Args:
        cve: CVE candidate to verify
        llm_manager: LLM manager instance
        rag_manager: Optional RAG manager for context
        model_name: Optional model name override
        use_cot: Enable Chain of Thought reasoning
    
    Returns:
        Exploitation plan dict
    """
    if use_cot:
        # Use CoT-enhanced prompt
        prompt = PromptTemplates.plan_exploitation_cot(cve)
        answer, cot_result = llm_manager.call_with_cot_json(
            prompt=prompt,
            model=model_name,
        )
        return answer
    else:
        # Standard approach
        prompt = PromptTemplates.plan_exploitation(cve)
        response = llm_manager.call_with_rag(
            prompt=prompt,
            cve_id=cve.cve_id,
            model=model_name,
            json_mode=True,
            rag_manager=rag_manager
        )
        return llm_manager.parse_json_response(response)


def verify_cve_with_cot(
    cve: CVECandidate,
    llm_manager: LLMManager,
    model_name: Optional[str] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Verify CVE using Chain of Thought reasoning.
    
    Returns:
        Tuple of (exploitation plan dict, CoT reasoning result)
    """
    prompt = PromptTemplates.plan_exploitation_cot(cve)
    return llm_manager.call_with_cot_json(prompt=prompt, model=model_name)


__all__ = [
    # Core classes
    "LLMManager",
    "PromptTemplates",
    # Chain of Thought
    "ChainOfThoughtPrompts",
    "ChainOfThoughtParser",
    "ChainOfThoughtReasoner",
    "ReasoningChain",
    "ReasoningStep",
    "ReasoningStrategy",
    # Factory functions
    "create_llm_manager",
    "verify_cve_with_llm",
    "verify_cve_with_cot",
]
