#!/usr/bin/env python3
"""
Build Knowledge Bases Script.

One-time setup script to index all knowledge bases for the AutoPentester RAG system.
Indexes:
- Parser library functions (from src/parsers/)
- Exploit playbooks (from knowledge/playbooks/)
- Failure cases database (from knowledge/failures.db)

Usage:
    python scripts/build_knowledge_bases.py [--parser-dir DIR] [--playbook-dir DIR]
"""

import argparse
import os
import sys
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from src.rag.rag_manager import RAGManager
from src.rag.vector_store import VectorStore
from src.utils.logger import logger


def main():
    """Build all knowledge bases for the RAG system."""
    parser = argparse.ArgumentParser(
        description="Build knowledge bases for AutoPentester RAG system"
    )
    parser.add_argument(
        "--parser-dir",
        default="src/parsers",
        help="Directory containing parser modules (default: src/parsers)",
    )
    parser.add_argument(
        "--playbook-dir",
        default="knowledge/playbooks",
        help="Directory containing exploit playbooks (default: knowledge/playbooks)",
    )
    parser.add_argument(
        "--failures-db",
        default="knowledge/failures.db",
        help="Path to failure cases database (default: knowledge/failures.db)",
    )
    parser.add_argument(
        "--persist-dir",
        default="./chroma_db",
        help="ChromaDB persistence directory (default: ./chroma_db)",
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Enable verbose output",
    )

    args = parser.parse_args()

    # Change to project root for relative paths
    os.chdir(project_root)

    print("=" * 60)
    print("AutoPentester Knowledge Base Builder")
    print("=" * 60)
    print()

    # Initialize RAG manager with custom persist directory
    print("[1/4] Initializing RAG Manager...")
    try:
        vector_store = VectorStore(persist_directory=Path(args.persist_dir))
        rag_manager = RAGManager(vector_store=vector_store)
        print(f"  - ChromaDB initialized at: {args.persist_dir}")
    except Exception as e:
        logger.error(f"Failed to initialize RAG Manager: {e}")
        print(f"  ERROR: Failed to initialize RAG Manager: {e}")
        sys.exit(1)

    # Index parser library
    print()
    print("[2/4] Indexing Parser Library...")
    try:
        parser_count = rag_manager.index_parser_library(args.parser_dir)
        print(f"  - Indexed {parser_count} parser functions from {args.parser_dir}")
    except Exception as e:
        logger.warning(f"Failed to index parser library: {e}")
        print(f"  WARNING: Failed to index parser library: {e}")
        parser_count = 0

    # Index exploit playbooks
    print()
    print("[3/4] Indexing Exploit Playbooks...")
    try:
        playbook_count = rag_manager.index_exploit_playbooks(args.playbook_dir)
        print(f"  - Indexed {playbook_count} playbooks from {args.playbook_dir}")
    except Exception as e:
        logger.warning(f"Failed to index exploit playbooks: {e}")
        print(f"  WARNING: Failed to index exploit playbooks: {e}")
        playbook_count = 0

    # Index failure cases (if database exists)
    print()
    print("[4/4] Indexing Failure Cases...")
    failures_path = Path(args.failures_db)
    if failures_path.exists():
        try:
            failure_count = rag_manager.index_failure_cases(args.failures_db)
            print(f"  - Indexed {failure_count} failure cases from {args.failures_db}")
        except Exception as e:
            logger.warning(f"Failed to index failure cases: {e}")
            print(f"  WARNING: Failed to index failure cases: {e}")
            failure_count = 0
    else:
        print(f"  - No failure database found at {args.failures_db} (will be created on first failure)")
        failure_count = 0

    # Summary
    print()
    print("=" * 60)
    print("INDEXING COMPLETE")
    print("=" * 60)
    print(f"  Parser functions: {parser_count}")
    print(f"  Exploit playbooks: {playbook_count}")
    print(f"  Failure cases: {failure_count}")
    print(f"  Total documents: {parser_count + playbook_count + failure_count}")
    print()
    print(f"Knowledge bases stored in: {args.persist_dir}")
    print()

    # Verify by running a test search
    if args.verbose:
        print("Running verification searches...")
        print()

        # Test playbook search
        playbook_results = rag_manager.search_exploit_playbooks("FTP backdoor", n_results=1)
        if playbook_results:
            print("  Playbook search test: PASS")
            print(f"    Query: 'FTP backdoor'")
            print(f"    Result: {playbook_results[0].get('metadata', {}).get('cve_ids', 'N/A')}")
        else:
            print("  Playbook search test: NO RESULTS")

        # Test parser search
        parser_results = rag_manager.search_parser_library("parse nmap XML", n_results=1)
        if parser_results:
            print("  Parser search test: PASS")
            print(f"    Query: 'parse nmap XML'")
            print(f"    Result: {parser_results[0].get('metadata', {}).get('function_name', 'N/A')}")
        else:
            print("  Parser search test: NO RESULTS")

        print()

    print("Knowledge bases are ready for use!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
