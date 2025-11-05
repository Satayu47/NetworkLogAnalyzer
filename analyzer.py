#!/usr/bin/env python3
"""
Network Log Analyzer - Main Entry Point
Professional cybersecurity tool launcher.
"""

import sys
import os
from pathlib import Path

# Add src directory to path for imports
src_path = Path(__file__).parent / "src"
sys.path.insert(0, str(src_path))

# Now import and run the CLI
from cli import analyze

if __name__ == '__main__':
    analyze()