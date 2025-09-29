#!/usr/bin/env python3
"""
Path Setup Helper

This module helps configure Python paths for the passive reconnaissance tool.
Import this at the beginning of scripts that need to access the src modules.
"""

import sys
import os
from pathlib import Path


def setup_project_paths():
    """Set up Python paths for the project"""
    # Get the project root directory
    current_file = Path(__file__).resolve()
    project_root = current_file.parent
    
    # Define important paths
    src_path = project_root / "src"
    config_path = project_root / "config"
    
    # Add paths to sys.path if they exist and aren't already added
    paths_to_add = [
        str(project_root),
        str(src_path),
        str(config_path)
    ]
    
    for path in paths_to_add:
        if os.path.exists(path) and path not in sys.path:
            sys.path.insert(0, path)
    
    return {
        'project_root': project_root,
        'src_path': src_path,
        'config_path': config_path
    }


def check_project_structure():
    """Check if the project structure is correct"""
    project_root = Path(__file__).parent
    
    required_paths = [
        project_root / "src",
        project_root / "src" / "core",
        project_root / "src" / "collectors", 
        project_root / "src" / "analyzers",
        project_root / "src" / "reporters",
        project_root / "src" / "utils",
        project_root / "config",
        project_root / "requirements.txt"
    ]
    
    missing_paths = []
    for path in required_paths:
        if not path.exists():
            missing_paths.append(str(path))
    
    if missing_paths:
        print("❌ Missing project structure components:")
        for path in missing_paths:
            print(f"   • {path}")
        return False
    
    print("✅ Project structure is correct")
    return True


def verify_imports():
    """Verify that core imports work"""
    try:
        # Try importing core modules
        from src.core.domain_validator import DomainValidator
        from config.settings import load_config
        
        print("✅ Core imports successful")
        return True
        
    except ImportError as e:
        print(f"❌ Import error: {e}")
        return False


if __name__ == "__main__":
    """Run project structure and import checks"""
    print("🔍 Passive Reconnaissance Tool - Path Setup Check")
    print("=" * 50)
    
    # Setup paths
    paths = setup_project_paths()
    print(f"📁 Project root: {paths['project_root']}")
    print(f"📁 Source path: {paths['src_path']}")
    print(f"📁 Config path: {paths['config_path']}")
    print()
    
    # Check structure
    if check_project_structure():
        print()
        # Check imports
        if verify_imports():
            print("\n🎉 Everything looks good! You can run the tools.")
        else:
            print("\n❌ Import issues detected. Check your Python environment.")
    else:
        print("\n❌ Project structure issues detected.")
        print("Make sure you're in the correct directory and all files are present.")