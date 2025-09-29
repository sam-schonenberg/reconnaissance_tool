import os
from pathlib import Path

def create_output_directory(domain, timestamp):
    output_dir = Path(f"output/{domain}_{timestamp}")
    output_dir.mkdir(parents=True, exist_ok=True)
    return output_dir