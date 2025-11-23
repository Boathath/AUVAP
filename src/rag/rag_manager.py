"""
RAG Manager for managing context retrieval and session state.

Handles:
- Session-based context management
- Verification results storage
- Tool output history
- False positive tracking
"""

import json
from datetime import datetime
from typing import Any, Dict, List, Optional
from uuid import uuid4

from src.rag.vector_store import VectorStore
from src.utils.logger import logger


class RAGManager:
    """Manages RAG context and retrieval for LLM interactions."""
    
    def __init__(self, vector_store: Optional[VectorStore] = None):
        self.vector_store = vector_store or VectorStore()
        self.current_session_id: Optional[str] = None
        
        # Collection names
        self.VERIFICATION_COLLECTION = "verification_results"
        self.TOOL_OUTPUT_COLLECTION = "tool_outputs"
        self.FALSE_POSITIVE_COLLECTION = "false_positives"
        self.SESSION_COLLECTION = "sessions"
        self.LLM_HISTORY_COLLECTION = "llm_history"
        self.METASPLOIT_MODULES_COLLECTION = "metasploit_modules"
        
        logger.debug("RAGManager initialized")
    
    def start_session(self, target: str, cve_id: Optional[str] = None) -> str:
        """Start a new pentest session."""
        session_id = str(uuid4())
        self.current_session_id = session_id
        
        session_data = {
            "session_id": session_id,
            "target": target,
            "cve_id": cve_id or "unknown",
            "start_time": datetime.utcnow().isoformat(),
            "status": "active"
        }
        
        # Store session metadata
        self.vector_store.add_document(
            collection_name=self.SESSION_COLLECTION,
            doc_id=session_id,
            text=json.dumps(session_data),
            metadata=session_data
        )
        
        logger.info(f"Started session {session_id} for target {target}")
        return session_id
    
    def end_session(self, session_id: Optional[str] = None) -> None:
        """End a pentest session."""
        sid = session_id or self.current_session_id
        if not sid:
            logger.warning("No active session to end")
            return
        
        logger.info(f"Ended session {sid}")
        if self.current_session_id == sid:
            self.current_session_id = None
    
    def add_verification_result(
        self,
        cve_id: str,
        target: str,
        result: str,
        success: bool,
        metadata: Optional[Dict[str, Any]] = None
    ) -> None:
        """Store verification result in RAG."""
        doc_id = f"verify_{cve_id}_{target}_{uuid4().hex[:8]}"
        
        doc_metadata = {
            "cve_id": cve_id,
            "target": target,
            "success": success,
            "timestamp": datetime.utcnow().isoformat(),
            "session_id": self.current_session_id or "unknown",
            **(metadata or {})
        }
        
        self.vector_store.add_document(
            collection_name=self.VERIFICATION_COLLECTION,
            doc_id=doc_id,
            text=result,
            metadata=doc_metadata
        )
        
        logger.debug(f"Added verification result for {cve_id}")
    
    def add_tool_output(
        self,
        tool_name: str,
        output: str,
        metadata: Optional[Dict[str, Any]] = None
    ) -> None:
        """Store tool output in RAG."""
        doc_id = f"tool_{tool_name}_{uuid4().hex[:8]}"
        
        doc_metadata = {
            "tool_name": tool_name,
            "timestamp": datetime.utcnow().isoformat(),
            "session_id": self.current_session_id or "unknown",
            **(metadata or {})
        }
        
        self.vector_store.add_document(
            collection_name=self.TOOL_OUTPUT_COLLECTION,
            doc_id=doc_id,
            text=output,
            metadata=doc_metadata
        )
        
        logger.debug(f"Added tool output for {tool_name}")
    
    def add_false_positive(
        self,
        cve_id: str,
        target: str,
        reason: str,
        metadata: Optional[Dict[str, Any]] = None
    ) -> None:
        """Store false positive result."""
        doc_id = f"fp_{cve_id}_{target}_{uuid4().hex[:8]}"
        
        doc_metadata = {
            "cve_id": cve_id,
            "target": target,
            "timestamp": datetime.utcnow().isoformat(),
            "session_id": self.current_session_id or "unknown",
            **(metadata or {})
        }
        
        self.vector_store.add_document(
            collection_name=self.FALSE_POSITIVE_COLLECTION,
            doc_id=doc_id,
            text=reason,
            metadata=doc_metadata
        )
        
        logger.info(f"Marked {cve_id} as false positive for {target}")
    
    def add_llm_call(
        self,
        cve_id: str,
        prompt: str,
        response: str,
        model: str,
        metadata: Optional[Dict[str, Any]] = None
    ) -> None:
        """Store LLM interaction in RAG."""
        doc_id = f"llm_{cve_id}_{uuid4().hex[:8]}"
        
        doc_metadata = {
            "cve_id": cve_id,
            "model": model,
            "timestamp": datetime.utcnow().isoformat(),
            "session_id": self.current_session_id or "unknown",
            **(metadata or {})
        }
        
        # Store prompt and response combined
        content = f"Prompt: {prompt}\n\nResponse: {response}"
        
        self.vector_store.add_document(
            collection_name=self.LLM_HISTORY_COLLECTION,
            doc_id=doc_id,
            text=content,
            metadata=doc_metadata
        )
        
        logger.debug(f"Added LLM call history for {cve_id}")

    def get_relevant_context(
        self,
        query: str,
        cve_id: Optional[str] = None,
        n_results: int = 5
    ) -> str:
        """Retrieve relevant context for a query."""
        contexts = []
        
        # Build filter
        filter_dict = {}
        if cve_id:
            filter_dict["cve_id"] = cve_id
        
        # Search verification results
        verification_results = self.vector_store.search(
            collection_name=self.VERIFICATION_COLLECTION,
            query=query,
            n_results=n_results,
            filter_metadata=filter_dict if filter_dict else None
        )
        
        if verification_results:
            contexts.append("## Previous Verification Results:")
            for result in verification_results:
                contexts.append(f"- {result['document']}")
        
        # Search tool outputs
        tool_results = self.vector_store.search(
            collection_name=self.TOOL_OUTPUT_COLLECTION,
            query=query,
            n_results=n_results
        )
        
        if tool_results:
            contexts.append("\n## Related Tool Outputs:")
            for result in tool_results:
                tool_name = result['metadata'].get('tool_name', 'unknown')
                contexts.append(f"- [{tool_name}] {result['document'][:200]}...")
        
        # Search false positives
        fp_results = self.vector_store.search(
            collection_name=self.FALSE_POSITIVE_COLLECTION,
            query=query,
            n_results=n_results,
            filter_metadata=filter_dict if filter_dict else None
        )
        
        if fp_results:
            contexts.append("\n## Known False Positives:")
            for result in fp_results:
                contexts.append(f"- {result['document']}")
        
        # Search Metasploit modules
        msf_results = []
        seen_docs = set()
        
        # 1. Search by CVE ID if available (high priority)
        if cve_id and cve_id.lower() != "unknown":
            cve_results = self.vector_store.search(
                collection_name=self.METASPLOIT_MODULES_COLLECTION,
                query=cve_id,
                n_results=5
            )
            for res in cve_results:
                if res['document'] not in seen_docs:
                    msf_results.append(res)
                    seen_docs.add(res['document'])
        
        # 2. Search by general query (lower priority)
        # Only if we don't have enough results
        if len(msf_results) < n_results:
            general_results = self.vector_store.search(
                collection_name=self.METASPLOIT_MODULES_COLLECTION,
                query=query,
                n_results=n_results
            )
            for res in general_results:
                if res['document'] not in seen_docs:
                    msf_results.append(res)
                    seen_docs.add(res['document'])
        
        # Limit to n_results
        msf_results = msf_results[:n_results]
        
        if msf_results:
            contexts.append("\n## Available Metasploit Modules:")
            for result in msf_results:
                contexts.append(f"- {result['document']}")
        
        if not contexts:
            return "No relevant context found."
        
        return "\n".join(contexts)
    
    def get_session_history(self, session_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Get all context from a session."""
        sid = session_id or self.current_session_id
        if not sid:
            return []
        
        history = []
        
        # Get verification results
        verifications = self.vector_store.search(
            collection_name=self.VERIFICATION_COLLECTION,
            query="*",
            n_results=100,
            filter_metadata={"session_id": sid}
        )
        history.extend(verifications)
        
        # Get tool outputs
        tools = self.vector_store.search(
            collection_name=self.TOOL_OUTPUT_COLLECTION,
            query="*",
            n_results=100,
            filter_metadata={"session_id": sid}
        )
        history.extend(tools)
        
        return history
    
    def get_llm_history(
        self,
        cve_id: Optional[str] = None,
        session_id: Optional[str] = None,
        limit: int = 10
    ) -> List[Dict[str, Any]]:
        """Retrieve LLM call history."""
        filter_dict = {}
        if cve_id:
            filter_dict["cve_id"] = cve_id
        if session_id:
            filter_dict["session_id"] = session_id
            
        results = self.vector_store.search(
            collection_name=self.LLM_HISTORY_COLLECTION,
            query="*",  # Retrieve all matching filters
            n_results=limit,
            filter_metadata=filter_dict if filter_dict else None
        )
        
        return results
    
    def add_metasploit_module(
        self,
        module_name: str,
        description: str,
        rank: str,
        metadata: Optional[Dict[str, Any]] = None
    ) -> None:
        """Store Metasploit module info in RAG."""
        # Create a unique ID for the module
        doc_id = f"msf_module_{module_name.replace('/', '_')}"
        
        # Create a rich text representation for semantic search
        text = f"Metasploit Module: {module_name}\nDescription: {description}\nRank: {rank}"
        
        doc_metadata = {
            "module_name": module_name,
            "rank": rank,
            "type": "exploit" if "exploit" in module_name else "auxiliary",
            "timestamp": datetime.utcnow().isoformat(),
            **(metadata or {})
        }
        
        self.vector_store.add_document(
            collection_name=self.METASPLOIT_MODULES_COLLECTION,
            doc_id=doc_id,
            text=text,
            metadata=doc_metadata
        )
        
        logger.debug(f"Added Metasploit module {module_name}")

    def search_metasploit_modules(self, query: str, n_results: int = 5) -> List[Dict[str, Any]]:
        """Search for relevant Metasploit modules."""
        return self.vector_store.search(
            collection_name=self.METASPLOIT_MODULES_COLLECTION,
            query=query,
            n_results=n_results
        )

    def get_verified_module(self, cve_id: str) -> Optional[str]:
        """Retrieve a previously verified module for a CVE."""
        results = self.vector_store.search(
            collection_name=self.VERIFICATION_COLLECTION,
            query=cve_id,
            n_results=5,
            filter_metadata={"cve_id": cve_id, "success": True}
        )
        
        for res in results:
            meta = res.get('metadata', {})
            if meta.get('success') and meta.get('module_used'):
                return meta.get('module_used')
        return None
