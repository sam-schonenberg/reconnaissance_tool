#!/usr/bin/env python3
"""
General Helper Functions

Common utility functions used throughout the application.
"""

import re
import hashlib
import time
from datetime import datetime, timezone


def clean_string(text, max_length=None):
    """Clean and normalize string input"""
    if not text:
        return ""
    
    # Remove extra whitespace
    cleaned = re.sub(r'\s+', ' ', str(text).strip())
    
    # Truncate if necessary
    if max_length and len(cleaned) > max_length:
        cleaned = cleaned[:max_length-3] + "..."
    
    return cleaned


def normalize_domain(domain):
    """Normalize domain name"""
    if not domain:
        return ""
    
    # Remove protocol if present
    domain = re.sub(r'^https?://', '', domain)
    
    # Remove trailing slash
    domain = domain.rstrip('/')
    
    # Convert to lowercase
    domain = domain.lower().strip()
    
    # Remove www prefix for comparison
    if domain.startswith('www.'):
        domain = domain[4:]
    
    return domain


def extract_emails_from_text(text):
    """Extract email addresses from text"""
    if not text:
        return []
    
    email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
    emails = re.findall(email_pattern, text)
    
    # Filter out common false positives
    filtered_emails = []
    for email in emails:
        email = email.lower()
        if not any(pattern in email for pattern in [
            'example@', 'test@', 'noreply@', 'no-reply@',
            '.png', '.jpg', '.gif', '.css', '.js'
        ]):
            filtered_emails.append(email)
    
    return list(set(filtered_emails))


def generate_hash(data, algorithm='sha256'):
    """Generate hash of data"""
    if isinstance(data, str):
        data = data.encode('utf-8')
    
    hash_func = getattr(hashlib, algorithm)()
    hash_func.update(data)
    return hash_func.hexdigest()


def safe_int(value, default=0):
    """Safely convert value to integer"""
    try:
        return int(value)
    except (ValueError, TypeError):
        return default


def safe_float(value, default=0.0):
    """Safely convert value to float"""
    try:
        return float(value)
    except (ValueError, TypeError):
        return default


def format_bytes(bytes_value):
    """Format bytes in human readable format"""
    if not isinstance(bytes_value, (int, float)):
        return "0 B"
    
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if bytes_value < 1024.0:
            return f"{bytes_value:.1f} {unit}"
        bytes_value /= 1024.0
    
    return f"{bytes_value:.1f} PB"


def format_duration(seconds):
    """Format duration in human readable format"""
    if not isinstance(seconds, (int, float)):
        return "0s"
    
    hours, remainder = divmod(int(seconds), 3600)
    minutes, seconds = divmod(remainder, 60)
    
    parts = []
    if hours:
        parts.append(f"{hours}h")
    if minutes:
        parts.append(f"{minutes}m")
    if seconds or not parts:
        parts.append(f"{seconds}s")
    
    return " ".join(parts)


def timestamp_to_datetime(timestamp):
    """Convert various timestamp formats to datetime"""
    if isinstance(timestamp, datetime):
        return timestamp
    
    if isinstance(timestamp, (int, float)):
        return datetime.fromtimestamp(timestamp, tz=timezone.utc)
    
    if isinstance(timestamp, str):
        # Try common formats
        formats = [
            '%Y-%m-%d %H:%M:%S',
            '%Y-%m-%dT%H:%M:%S',
            '%Y-%m-%dT%H:%M:%SZ',
            '%Y-%m-%d',
            '%d/%m/%Y',
            '%m/%d/%Y'
        ]
        
        for fmt in formats:
            try:
                return datetime.strptime(timestamp, fmt)
            except ValueError:
                continue
    
    return None


def retry_with_backoff(func, max_retries=3, base_delay=1, backoff_factor=2):
    """Retry function with exponential backoff"""
    for attempt in range(max_retries):
        try:
            return func()
        except Exception as e:
            if attempt == max_retries - 1:
                raise e
            
            delay = base_delay * (backoff_factor ** attempt)
            time.sleep(delay)


def merge_dictionaries(*dicts):
    """Merge multiple dictionaries recursively"""
    result = {}
    
    for d in dicts:
        if not isinstance(d, dict):
            continue
            
        for key, value in d.items():
            if key in result and isinstance(result[key], dict) and isinstance(value, dict):
                result[key] = merge_dictionaries(result[key], value)
            else:
                result[key] = value
    
    return result


def flatten_dict(d, parent_key='', sep='_'):
    """Flatten nested dictionary"""
    items = []
    
    for k, v in d.items():
        new_key = f"{parent_key}{sep}{k}" if parent_key else k
        
        if isinstance(v, dict):
            items.extend(flatten_dict(v, new_key, sep=sep).items())
        else:
            items.append((new_key, v))
    
    return dict(items)


def chunk_list(lst, chunk_size):
    """Split list into chunks of specified size"""
    for i in range(0, len(lst), chunk_size):
        yield lst[i:i + chunk_size]


def remove_duplicates(lst, key=None):
    """Remove duplicates from list while preserving order"""
    seen = set()
    result = []
    
    for item in lst:
        lookup_key = key(item) if key else item
        if lookup_key not in seen:
            seen.add(lookup_key)
            result.append(item)
    
    return result


def is_valid_url(url):
    """Check if string is a valid URL"""
    url_pattern = re.compile(
        r'^https?://'  # http:// or https://
        r'(?:(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+[A-Z]{2,6}\.?|'  # domain...
        r'localhost|'  # localhost...
        r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'  # ...or ip
        r'(?::\d+)?'  # optional port
        r'(?:/?|[/?]\S+)$', re.IGNORECASE)
    
    return url_pattern.match(url) is not None


def sanitize_filename(filename):
    """Sanitize filename for safe file system usage"""
    # Remove or replace invalid characters
    sanitized = re.sub(r'[<>:"/\\|?*]', '_', filename)
    
    # Remove leading/trailing dots and spaces
    sanitized = sanitized.strip('. ')
    
    # Limit length
    if len(sanitized) > 255:
        sanitized = sanitized[:255]
    
    return sanitized or 'untitled'


def get_current_timestamp():
    """Get current timestamp in ISO format"""
    return datetime.utcnow().isoformat() + 'Z'


def parse_csv_line(line, delimiter=','):
    """Parse CSV line handling quoted fields"""
    import csv
    import io
    
    reader = csv.reader(io.StringIO(line), delimiter=delimiter)
    return next(reader, [])