#!/usr/bin/env python3
"""
Simple launcher for the Passive Reconnaissance Tool GUI

This script provides a simple way to launch the GUI interface.
"""

import sys
import os
from pathlib import Path

def main():
    """Launch the GUI"""
    try:
        # Try to import and run the GUI
        from gui import main as gui_main
        gui_main()
        
    except ImportError as e:
        print("❌ Error: Could not import GUI module")
        print(f"   {e}")
        print("\n💡 Make sure you're in the correct directory and have all dependencies installed:")
        print("   pip install -r requirements.txt")
        sys.exit(1)
        
    except Exception as e:
        print(f"❌ Error launching GUI: {e}")
        sys.exit(1)

if __name__ == "__main__":
    # Print banner
    print("""
╔══════════════════════════════════════════════════════════════════════════════╗
║                    PASSIVE RECONNAISSANCE TOOL v1.0.0                       ║
║                               GUI LAUNCHER                                   ║
╚══════════════════════════════════════════════════════════════════════════════╝
""")
    
    main()