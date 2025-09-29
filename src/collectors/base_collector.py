#!/usr/bin/env python3
"""
Base Collector Class

All data collectors inherit from this base class to ensure consistent
interface and error handling.
"""

import time
from abc import ABC, abstractmethod


class BaseCollector(ABC):
    """Abstract base class for all reconnaissance collectors"""
    
    def __init__(self, domain, config, logger):
        self.domain = domain
        self.config = config
        self.logger = logger
        self.timeout = config.get('TIMEOUT', 10)
        self.max_workers = config.get('MAX_WORKERS', 20)
        
        # Common data that can be shared between collectors
        self.discovered_data = {
            'subdomains': set(),
            'emails': set(),
            'ip_addresses': set()
        }
    
    @abstractmethod
    def collect(self):
        """
        Main collection method that must be implemented by all collectors
        
        Returns:
            dict: Collection results with consistent structure
        """
        pass
    
    def update_discovered_data(self, data):
        """Update collector with data discovered by other collectors"""
        if 'subdomains' in data:
            self.discovered_data['subdomains'].update(data['subdomains'])
        if 'emails' in data:
            self.discovered_data['emails'].update(data['emails'])
        if 'ip_addresses' in data:
            self.discovered_data['ip_addresses'].update(data['ip_addresses'])
    
    def log_start(self, operation):
        """Log the start of a collection operation"""
        self.logger.info(f"Starting {operation} for {self.domain}")
    
    def log_success(self, operation, count=None):
        """Log successful completion of a collection operation"""
        count_msg = f" ({count} items)" if count is not None else ""
        self.logger.info(f"Completed {operation}{count_msg}")
    
    def log_error(self, operation, error):
        """Log an error during collection"""
        self.logger.error(f"Error in {operation}: {error}")
    
    def rate_limit(self, delay=1):
        """Apply rate limiting between requests"""
        time.sleep(delay)
    
    def handle_error(self, operation, error):
        """Standard error handling for collectors"""
        error_msg = f"{operation} error: {str(error)}"
        self.log_error(operation, error)
        return {"error": error_msg}
    
    def validate_result(self, result):
        """Validate that the result follows the expected structure"""
        if not isinstance(result, dict):
            return False
        
        # All results should have either data or an error
        has_data = any(key != 'error' for key in result.keys())
        has_error = 'error' in result
        
        return has_data or has_error
    
    def format_success_result(self, data, metadata=None):
        """Format a successful result with optional metadata"""
        result = {"data": data}
        
        if metadata:
            result["metadata"] = metadata
        
        # Add collection timestamp
        import datetime
        result["collected_at"] = datetime.datetime.utcnow().isoformat() + "Z"
        
        return result
    
    def is_quick_scan(self):
        """Check if this is a quick scan (skip time-intensive operations)"""
        return self.config.get('QUICK_SCAN', False)
    
    def should_skip_apis(self):
        """Check if API calls should be skipped"""
        return self.config.get('SKIP_APIS', False)