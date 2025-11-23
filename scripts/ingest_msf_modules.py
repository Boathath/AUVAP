#!/usr/bin/env python3
"""
Script to ingest Metasploit modules into the RAG system.
"""

import os
import sys
import re
import subprocess
import logging
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent.parent
sys.path.append(str(project_root))

from src.config.config_manager import ConfigManager
from src.rag.rag_manager import RAGManager

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger("ingest_msf")

def get_msf_modules():
    """Fetch modules from msfconsole."""
    logger.info("Fetching Metasploit modules (this may take a minute)...")
    
    # We search for exploits and auxiliary modules
    # Using a broad search might be too much output, let's try to get a good list
    # We can use 'search type:exploit' and 'search type:auxiliary scanner'
    
    modules = []
    
    commands = [
        "search type:exploit",
        "search type:auxiliary name:scanner" 
    ]
    
    for cmd in commands:
        logger.info(f"Running: {cmd}")
        try:
            # Run msfconsole non-interactively
            # We use -n to disable database if not needed, but search usually requires it or builds cache
            # -q for quiet
            full_cmd = ["msfconsole", "-q", "-x", f"{cmd}; exit"]
            
            process = subprocess.Popen(
                full_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )
            
            stdout, stderr = process.communicate()
            
            if process.returncode != 0:
                logger.error(f"msfconsole failed: {stderr}")
                continue
                
            # Parse output
            # Format:
            #    #    Name   Disclosure Date  Rank       Check  Description
            #    -    ----   ---------------  ----       -----  -----------
            #    1    path   date             rank       check  desc
            
            lines = stdout.splitlines()
            for line in lines:
                line = line.strip()
                if not line:
                    continue
                    
                # Skip headers and separators
                if line.startswith("Matching Modules") or line.startswith("=") or line.startswith("#") or line.startswith("-"):
                    continue
                    
                # Skip sub-targets
                if line.startswith(r"\_"):
                    continue
                
                # Parse line
                # We expect a number at the start
                match = re.match(r'^\s*\d+\s+([^\s]+)\s+([^\s]+)\s+([^\s]+)\s+([^\s]+)\s+(.+)$', line)
                # The columns are variable width, so regex might be tricky if fields are missing or contain spaces
                # Let's try a simpler split, but description can have spaces.
                # The columns seem to be: Name, Date, Rank, Check, Description
                # Date can be empty?
                
                # Let's try to split by whitespace with limit, but that won't work for description
                # The output is formatted as a table.
                
                parts = line.split()
                if len(parts) < 5:
                    continue
                    
                # parts[0] is index
                # parts[1] is Name
                # parts[2] is Date (usually)
                # parts[3] is Rank
                # parts[4] is Check
                # parts[5:] is Description
                
                # Sometimes Date is missing or different format?
                # Let's assume the standard format for now.
                
                name = parts[1]
                
                # Basic validation of name
                if not name.startswith("exploit/") and not name.startswith("auxiliary/"):
                    continue
                    
                # Try to extract other fields
                # Rank is usually one of: manual, low, average, normal, good, great, excellent
                ranks = ["manual", "low", "average", "normal", "good", "great", "excellent"]
                
                rank = "normal"
                description = ""
                
                # Find rank index
                rank_idx = -1
                for i, part in enumerate(parts):
                    if part in ranks:
                        rank_idx = i
                        break
                
                if rank_idx != -1:
                    rank = parts[rank_idx]
                    description = " ".join(parts[rank_idx+2:]) # +2 because +1 is 'Check' (Yes/No)
                else:
                    # Fallback
                    description = " ".join(parts[2:])
                
                modules.append({
                    "name": name,
                    "rank": rank,
                    "description": description
                })
                
        except Exception as e:
            logger.error(f"Error fetching modules: {e}")
            
    return modules

def main():
    config = ConfigManager()
    rag = RAGManager()
    
    modules = get_msf_modules()
    logger.info(f"Found {len(modules)} modules. Ingesting into RAG...")
    
    count = 0
    for mod in modules:
        rag.add_metasploit_module(
            module_name=mod["name"],
            description=mod["description"],
            rank=mod["rank"]
        )
        count += 1
        if count % 100 == 0:
            logger.info(f"Ingested {count} modules...")
            
    logger.info(f"Successfully ingested {count} Metasploit modules into RAG.")

if __name__ == "__main__":
    main()
