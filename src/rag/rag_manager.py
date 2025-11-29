"""
RAG Manager for managing context retrieval and session state.

Handles:
- Session-based context management
- Verification results storage
- Tool output history
- False positive tracking
- Parser library indexing
- Exploit playbook indexing
- Failure case learning
"""

import ast
import glob as glob_module
import json
import os
import re
import sqlite3
from datetime import datetime
from typing import Any, Dict, List, Optional
from uuid import uuid4

from src.rag.vector_store import VectorStore
from src.utils.logger import logger

# Optional frontmatter dependency for parsing playbook metadata
FRONTMATTER_AVAILABLE = False
frontmatter = None  # type: ignore

try:
    import frontmatter as _frontmatter  # type: ignore
    frontmatter = _frontmatter
    FRONTMATTER_AVAILABLE = True
except ImportError:
    logger.debug("frontmatter not installed, using fallback playbook parsing")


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
        self.PARSER_LIBRARY_COLLECTION = "parser_library"
        self.EXPLOIT_PLAYBOOKS_COLLECTION = "exploit_playbooks"
        self.FAILURE_CASES_COLLECTION = "failure_cases"
        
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
        
        # Build filter - use proper ChromaDB syntax
        filter_dict = None
        if cve_id:
            filter_dict = {"cve_id": cve_id}
        
        # Search verification results
        verification_results = self.vector_store.search(
            collection_name=self.VERIFICATION_COLLECTION,
            query=query,
            n_results=n_results,
            filter_metadata=filter_dict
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
            filter_metadata=filter_dict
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

        # Search exploit playbooks
        playbook_results = self.vector_store.search(
            collection_name=self.EXPLOIT_PLAYBOOKS_COLLECTION,
            query=query,
            n_results=3
        )

        if playbook_results:
            contexts.append("\n## Relevant Exploit Playbooks:")
            for result in playbook_results:
                meta = result.get("metadata", {})
                service = meta.get("service", "unknown")
                attack_type = meta.get("attack_type", "unknown")
                success_rate = meta.get("success_rate", 0)
                contexts.append(
                    f"- [{service}] {attack_type} (success rate: {success_rate})"
                )
                # Include first 300 chars of playbook content
                doc_preview = result["document"][:300].replace("\n", " ")
                contexts.append(f"  {doc_preview}...")

        # Search failure cases for similar errors
        failure_results = self.vector_store.search(
            collection_name=self.FAILURE_CASES_COLLECTION,
            query=query,
            n_results=3
        )

        if failure_results:
            contexts.append("\n## Similar Past Failures (for learning):")
            for result in failure_results:
                meta = result.get("metadata", {})
                failed_cmd = meta.get("command", "")[:100]
                correction = meta.get("corrected_command", "")[:100]
                contexts.append(f"- Failed: {failed_cmd}")
                if correction:
                    contexts.append(f"  Correction: {correction}")
        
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
            filter_metadata={"cve_id": cve_id}
        )
        
        for res in results:
            meta = res.get('metadata', {})
            if meta.get('success') and meta.get('module_used'):
                return meta.get('module_used')
        return None

    def index_parser_library(self, parser_dir: str = "src/parsers") -> int:
        """
        Index all parser functions from parser library.

        Extracts function signatures and docstrings from parser modules
        to enable semantic search for appropriate parsing functions.

        Args:
            parser_dir: Directory containing parser Python files

        Returns:
            Number of parser functions indexed
        """
        indexed_count = 0

        for file_path in glob_module.glob(f"{parser_dir}/*.py"):
            if file_path.endswith("__init__.py"):
                continue

            try:
                with open(file_path, "r", encoding="utf-8") as f:
                    source = f.read()
                tree = ast.parse(source)
            except (SyntaxError, IOError) as e:
                logger.warning(f"Failed to parse {file_path}: {e}")
                continue

            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef):
                    # Focus on parse_* functions and public methods
                    if node.name.startswith("_") and not node.name.startswith("__"):
                        continue

                    # Extract docstring
                    docstring = ast.get_docstring(node)
                    if not docstring:
                        continue

                    # Create function signature
                    args = []
                    for arg in node.args.args:
                        if arg.arg != "self":
                            args.append(arg.arg)
                    func_sig = f"{node.name}({', '.join(args)})"

                    # Create rich text for embedding
                    text = f"{func_sig}\n{docstring}"

                    # Determine tool name from function name
                    tool_name = "unknown"
                    if "_" in node.name:
                        parts = node.name.split("_")
                        if len(parts) > 1:
                            tool_name = parts[1]  # e.g., "parse_nmap_xml" -> "nmap"

                    # Store in vector DB
                    doc_id = f"parser_{os.path.basename(file_path)}_{node.name}"
                    self.vector_store.add_document(
                        collection_name=self.PARSER_LIBRARY_COLLECTION,
                        doc_id=doc_id,
                        text=text,
                        metadata={
                            "function_name": node.name,
                            "tool": tool_name,
                            "file": file_path,
                            "type": "parser"
                        }
                    )
                    indexed_count += 1

        logger.info(f"Indexed {indexed_count} parser functions from {parser_dir}")
        return indexed_count

    def index_exploit_playbooks(self, playbook_dir: str = "knowledge/playbooks") -> int:
        """
        Index exploit playbook Markdown files.

        Parses YAML frontmatter and content from playbook files to enable
        semantic search for exploitation strategies.

        Args:
            playbook_dir: Directory containing playbook Markdown files

        Returns:
            Number of playbooks indexed
        """
        indexed_count = 0

        for file_path in glob_module.glob(f"{playbook_dir}/*.md"):
            try:
                with open(file_path, "r", encoding="utf-8") as f:
                    content = f.read()
            except IOError as e:
                logger.warning(f"Failed to read {file_path}: {e}")
                continue

            # Parse frontmatter and content
            metadata: Dict[str, Any] = {}
            body = content

            if FRONTMATTER_AVAILABLE and frontmatter is not None:
                try:
                    post = frontmatter.loads(content)
                    metadata = dict(post.metadata) if post.metadata else {}
                    body = post.content
                except Exception as e:
                    logger.warning(f"Failed to parse frontmatter in {file_path}: {e}")
            else:
                # Fallback: simple frontmatter parsing
                metadata, body = self._parse_frontmatter_fallback(content)

            # Create rich text for embedding
            service = metadata.get("service", "unknown")
            attack_type = metadata.get("attack_type", "unknown")
            success_rate = metadata.get("success_rate", 0)
            prerequisites = metadata.get("prerequisites", [])
            cve_ids = metadata.get("cve_ids", [])

            text = f"""Service: {service}
Attack Type: {attack_type}
Success Rate: {success_rate}
Prerequisites: {', '.join(prerequisites) if isinstance(prerequisites, list) else prerequisites}
CVEs: {', '.join(cve_ids) if isinstance(cve_ids, list) else cve_ids}

Content:
{body}
"""

            doc_id = f"playbook_{os.path.basename(file_path).replace('.md', '')}"

            # Convert lists to JSON strings for ChromaDB compatibility
            ports = metadata.get("ports", [])
            ports_str = json.dumps(ports) if isinstance(ports, list) else str(ports)
            cve_ids_str = (
                json.dumps(cve_ids) if isinstance(cve_ids, list) else str(cve_ids)
            )
            prerequisites_str = (
                json.dumps(prerequisites) if isinstance(prerequisites, list) else str(prerequisites)
            )

            self.vector_store.add_document(
                collection_name=self.EXPLOIT_PLAYBOOKS_COLLECTION,
                doc_id=doc_id,
                text=text,
                metadata={
                    "service": service,
                    "attack_type": attack_type,
                    "success_rate": float(success_rate) if success_rate else 0.0,
                    "ports": ports_str,
                    "cve_ids": cve_ids_str,
                    "prerequisites": prerequisites_str,
                    "file": file_path,
                    "type": "playbook"
                }
            )
            indexed_count += 1

        logger.info(f"Indexed {indexed_count} exploit playbooks from {playbook_dir}")
        return indexed_count

    def _parse_frontmatter_fallback(self, content: str) -> tuple:
        """
        Simple fallback frontmatter parser when python-frontmatter is unavailable.

        Args:
            content: Markdown content with YAML frontmatter

        Returns:
            Tuple of (metadata dict, body string)
        """
        metadata: Dict[str, Any] = {}
        body = content

        if content.startswith("---"):
            parts = content.split("---", 2)
            if len(parts) >= 3:
                yaml_section = parts[1].strip()
                body = parts[2].strip()

                # Simple YAML parsing for common keys
                for line in yaml_section.split("\n"):
                    line = line.strip()
                    if ":" in line and not line.startswith("#"):
                        key, value = line.split(":", 1)
                        key = key.strip()
                        value = value.strip()

                        # Handle lists
                        if value.startswith("[") and value.endswith("]"):
                            # Parse simple list
                            list_content = value[1:-1]
                            items = [
                                item.strip().strip('"').strip("'")
                                for item in list_content.split(",")
                            ]
                            metadata[key] = items
                        elif value.replace(".", "").isdigit():
                            # Numeric value
                            metadata[key] = (
                                float(value) if "." in value else int(value)
                            )
                        else:
                            # String value
                            metadata[key] = value.strip('"').strip("'")

        return metadata, body

    def index_failure_cases(self, db_path: str = "knowledge/failures.db") -> int:
        """
        Index failure cases from SQLite database.

        Stores failed command attempts and their corrections to enable
        learning from past mistakes.

        Args:
            db_path: Path to SQLite database file

        Returns:
            Number of failure cases indexed
        """
        indexed_count = 0

        try:
            conn = sqlite3.connect(db_path)
            cursor = conn.cursor()

            # Create table if not exists
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS failures (
                    id INTEGER PRIMARY KEY,
                    command TEXT,
                    error_output TEXT,
                    corrected_command TEXT,
                    success_signature TEXT,
                    cve_id TEXT,
                    timestamp TEXT
                )
            """)
            conn.commit()

            # Index existing failures
            cursor.execute("SELECT * FROM failures")
            for row in cursor.fetchall():
                if len(row) >= 6:
                    failure_id = row[0]
                    command = row[1] or ""
                    error_output = row[2] or ""
                    corrected_command = row[3] or ""
                    cve_id = row[5] or "unknown"

                    text = (
                        f"Failed Command: {command}\n"
                        f"Error: {error_output}\n"
                        f"Correction: {corrected_command}"
                    )

                    self.vector_store.add_document(
                        collection_name=self.FAILURE_CASES_COLLECTION,
                        doc_id=f"failure_{failure_id}",
                        text=text,
                        metadata={
                            "command": command,
                            "error_output": error_output[:500],
                            "corrected_command": corrected_command,
                            "cve_id": cve_id,
                            "type": "failure_case"
                        }
                    )
                    indexed_count += 1

            conn.close()
            logger.info(f"Indexed {indexed_count} failure cases from {db_path}")

        except sqlite3.Error as e:
            logger.error(f"Database error indexing failures: {e}")
        except Exception as e:
            logger.error(f"Error indexing failure cases: {e}")

        return indexed_count

    def add_failure_case(
        self,
        command: str,
        error_output: str,
        corrected_command: str,
        cve_id: str,
        success_signature: Optional[str] = None,
        db_path: str = "knowledge/failures.db"
    ) -> None:
        """
        Add a failure case to the database and index.

        Args:
            command: The failed command
            error_output: Error message or output
            corrected_command: The corrected command that worked
            cve_id: Related CVE identifier
            success_signature: Optional signature indicating success
            db_path: Path to SQLite database
        """
        try:
            conn = sqlite3.connect(db_path)
            cursor = conn.cursor()

            # Ensure table exists
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS failures (
                    id INTEGER PRIMARY KEY,
                    command TEXT,
                    error_output TEXT,
                    corrected_command TEXT,
                    success_signature TEXT,
                    cve_id TEXT,
                    timestamp TEXT
                )
            """)

            # Insert failure case
            cursor.execute(
                """INSERT INTO failures 
                   (command, error_output, corrected_command, success_signature, 
                    cve_id, timestamp)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    command,
                    error_output,
                    corrected_command,
                    success_signature or "",
                    cve_id,
                    datetime.utcnow().isoformat()
                )
            )
            failure_id = cursor.lastrowid
            conn.commit()
            conn.close()

            # Also add to vector store
            text = (
                f"Failed Command: {command}\n"
                f"Error: {error_output}\n"
                f"Correction: {corrected_command}"
            )

            self.vector_store.add_document(
                collection_name=self.FAILURE_CASES_COLLECTION,
                doc_id=f"failure_{failure_id}",
                text=text,
                metadata={
                    "command": command,
                    "error_output": error_output[:500],
                    "corrected_command": corrected_command,
                    "cve_id": cve_id,
                    "type": "failure_case"
                }
            )

            logger.info(f"Added failure case for {cve_id}")

        except Exception as e:
            logger.error(f"Error adding failure case: {e}")

    def search_exploit_playbooks(
        self,
        query: str,
        n_results: int = 5
    ) -> List[Dict[str, Any]]:
        """
        Search for relevant exploit playbooks.

        Args:
            query: Search query (e.g., CVE ID, service name, attack type)
            n_results: Maximum number of results to return

        Returns:
            List of matching playbook documents with metadata
        """
        return self.vector_store.search(
            collection_name=self.EXPLOIT_PLAYBOOKS_COLLECTION,
            query=query,
            n_results=n_results
        )

    def search_parser_library(
        self,
        query: str,
        n_results: int = 5
    ) -> List[Dict[str, Any]]:
        """
        Search for relevant parser functions.

        Args:
            query: Search query (e.g., tool name, output format)
            n_results: Maximum number of results to return

        Returns:
            List of matching parser function documents with metadata
        """
        return self.vector_store.search(
            collection_name=self.PARSER_LIBRARY_COLLECTION,
            query=query,
            n_results=n_results
        )

    def search_failure_cases(
        self,
        query: str,
        n_results: int = 5
    ) -> List[Dict[str, Any]]:
        """
        Search for similar failure cases to learn from.

        Args:
            query: Search query (e.g., error message, command)
            n_results: Maximum number of results to return

        Returns:
            List of matching failure case documents with corrections
        """
        return self.vector_store.search(
            collection_name=self.FAILURE_CASES_COLLECTION,
            query=query,
            n_results=n_results
        )

    def index_all_knowledge_bases(
        self,
        parser_dir: str = "src/parsers",
        playbook_dir: str = "knowledge/playbooks",
        failures_db: str = "knowledge/failures.db"
    ) -> Dict[str, int]:
        """
        Index all knowledge bases at once.

        Args:
            parser_dir: Directory containing parser Python files
            playbook_dir: Directory containing playbook Markdown files
            failures_db: Path to failure cases SQLite database

        Returns:
            Dictionary with counts of indexed items per knowledge base
        """
        results = {
            "parsers": self.index_parser_library(parser_dir),
            "playbooks": self.index_exploit_playbooks(playbook_dir),
            "failures": self.index_failure_cases(failures_db)
        }

        total = sum(results.values())
        logger.info(f"Indexed {total} total items across all knowledge bases")

        return results
