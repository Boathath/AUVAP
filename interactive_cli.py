#!/usr/bin/env python3
"""
AUVAP LLM Interactive CLI Entry Point
Simple launcher for the interactive vulnerability verification menu
"""

import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent / "src"))

def main():
    """Main entry point"""
    try:
        from src.cli.streamlined_cli import main as streamlined_main
        streamlined_main()
    except ImportError as e:
        print(f"❌ Import error: {e}")
        print("Make sure you're in the project root directory and dependencies are installed:")
        print("  pip install -r requirements.txt")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n👋 Goodbye!")
        sys.exit(0)
    except Exception as e:
        print(f"❌ Fatal error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
