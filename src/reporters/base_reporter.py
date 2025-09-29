#!/usr/bin/env python3
"""
Base Reporter Class

Abstract base class for all report generators to ensure consistent interface.
"""

from abc import ABC, abstractmethod
from pathlib import Path


class BaseReporter(ABC):
    """Abstract base class for all report generators"""
    
    def __init__(self, output_dir, logger):
        self.output_dir = Path(output_dir)
        self.logger = logger
    
    @abstractmethod
    def generate_report(self, report_data):
        """
        Generate a report from the provided data
        
        Args:
            report_data (dict): Dictionary containing all reconnaissance data
                - domain: Target domain
                - timestamp: Generation timestamp
                - results: Dictionary of collector results
                - subdomains: List of discovered subdomains
                - emails: List of discovered emails
                - ip_addresses: List of discovered IP addresses
        """
        pass
    
    def ensure_output_dir(self):
        """Ensure output directory exists"""
        self.output_dir.mkdir(parents=True, exist_ok=True)
    
    def safe_get_data(self, data_dict, *keys, default=None):
        """Safely navigate nested dictionary structure"""
        current = data_dict
        for key in keys:
            if isinstance(current, dict) and key in current:
                current = current[key]
            else:
                return default
        return current
    
    def format_list(self, items, max_items=None, separator=", "):
        """Format list for display with optional truncation"""
        if not items:
            return "None"
        
        if max_items and len(items) > max_items:
            displayed = items[:max_items]
            remaining = len(items) - max_items
            return f"{separator.join(map(str, displayed))} ... and {remaining} more"
        
        return separator.join(map(str, items))
    
    def truncate_text(self, text, max_length=100):
        """Truncate text with ellipsis if too long"""
        if not text:
            return ""
        
        text = str(text)
        if len(text) <= max_length:
            return text
        
        return text[:max_length-3] + "..."