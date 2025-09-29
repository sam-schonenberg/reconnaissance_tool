#!/usr/bin/env python3
"""
Network Utility Functions

Common network-related utility functions used across collectors.
"""

import socket
import ipaddress
import requests
from urllib.parse import urlparse


def is_valid_ip(ip_string):
    """Check if string is a valid IP address"""
    try:
        ipaddress.ip_address(ip_string)
        return True
    except ValueError:
        return False


def is_private_ip(ip_string):
    """Check if IP address is private/internal"""
    try:
        ip = ipaddress.ip_address(ip_string)
        return ip.is_private
    except ValueError:
        return False


def resolve_hostname(hostname, record_type='A', timeout=5):
    """Resolve hostname to IP address"""
    try:
        import dns.resolver
        resolver = dns.resolver.Resolver()
        resolver.timeout = timeout
        resolver.lifetime = timeout
        
        answers = resolver.resolve(hostname, record_type)
        return [str(answer) for answer in answers]
    except Exception:
        return []


def check_port_open(host, port, timeout=3):
    """Check if a port is open on a host"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        return result == 0
    except Exception:
        return False


def get_ip_info(ip_address):
    """Get basic information about an IP address"""
    info = {
        'ip': ip_address,
        'is_private': False,
        'is_loopback': False,
        'is_multicast': False,
        'version': None
    }
    
    try:
        ip = ipaddress.ip_address(ip_address)
        info['is_private'] = ip.is_private
        info['is_loopback'] = ip.is_loopback
        info['is_multicast'] = ip.is_multicast
        info['version'] = ip.version
    except ValueError:
        pass
    
    return info


def normalize_url(url):
    """Normalize URL for consistent processing"""
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc.lower()}{parsed.path}"


def extract_domain_from_url(url):
    """Extract domain from URL"""
    try:
        parsed = urlparse(url)
        return parsed.netloc.lower()
    except Exception:
        return None


def is_domain_accessible(domain, timeout=10):
    """Check if domain is accessible via HTTP/HTTPS"""
    for scheme in ['https', 'http']:
        try:
            url = f"{scheme}://{domain}"
            response = requests.head(url, timeout=timeout, allow_redirects=True)
            if response.status_code < 400:
                return True, url
        except Exception:
            continue
    
    return False, None


def get_http_response_info(url, timeout=10):
    """Get basic HTTP response information"""
    try:
        response = requests.get(url, timeout=timeout, allow_redirects=True)
        return {
            'status_code': response.status_code,
            'final_url': response.url,
            'headers': dict(response.headers),
            'response_time': response.elapsed.total_seconds(),
            'content_length': len(response.content)
        }
    except Exception as e:
        return {'error': str(e)}


def cidr_to_ip_list(cidr, max_ips=254):
    """Convert CIDR notation to list of IP addresses"""
    try:
        network = ipaddress.ip_network(cidr, strict=False)
        return [str(ip) for ip in list(network.hosts())[:max_ips]]
    except Exception:
        return []


def is_same_network(ip1, ip2, netmask=24):
    """Check if two IPs are in the same network"""
    try:
        net1 = ipaddress.ip_network(f"{ip1}/{netmask}", strict=False)
        net2 = ipaddress.ip_network(f"{ip2}/{netmask}", strict=False)
        return net1.network_address == net2.network_address
    except Exception:
        return False


def get_network_range(ip_address, netmask=24):
    """Get network range for an IP address"""
    try:
        network = ipaddress.ip_network(f"{ip_address}/{netmask}", strict=False)
        return str(network)
    except Exception:
        return None