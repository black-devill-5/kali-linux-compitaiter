#!/usr/bin/env python3
"""
Auth Security Audit Tool
A defensive authentication security auditing tool for Kali Linux

Author: Security Auditor
Version: 1.0
License: Educational/Defensive Use Only
"""

import sys
import os

# Add src to path
sys.path.insert(0, os.path.dirname(__file__))

def main():
    """Main entry point"""
    try:
        from gui.main_window import main as gui_main
        gui_main()
    except ImportError as e:
        print(f"Error importing GUI module: {e}")
        print("Please ensure all dependencies are installed:")
        print("pip install -r requirements.txt")
        sys.exit(1)
    except Exception as e:
        print(f"Error starting application: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()