"""
Utility functions and helper modules.
"""

from .logger import setup_logger
from .file_handler import create_output_directory
from .search_history import get_default_history_manager, SearchHistory
from .network import (
    is_valid_ip, 
    is_private_ip, 
    resolve_hostname, 
    check_port_open,
    normalize_url,
    extract_domain_from_url
)
from .helpers import (
    clean_string,
    normalize_domain,
    extract_emails_from_text,
    generate_hash,
    format_bytes,
    format_duration,
    get_current_timestamp
)

__all__ = [
    'setup_logger',
    'create_output_directory', 
    'get_default_history_manager',
    'SearchHistory',
    'is_valid_ip',
    'is_private_ip',
    'resolve_hostname',
    'check_port_open',
    'normalize_url',
    'extract_domain_from_url',
    'clean_string',
    'normalize_domain', 
    'extract_emails_from_text',
    'generate_hash',
    'format_bytes',
    'format_duration',
    'get_current_timestamp'
]