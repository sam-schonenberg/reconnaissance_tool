#!/usr/bin/env python3
"""
Subdomain Discovery Collector

Discovers subdomains using multiple techniques:
- DNS brute force with common subdomain names
- Certificate transparency logs
- Search engine queries
- DNS zone transfer attempts
"""

import dns.resolver
import dns.zone
import dns.query
import requests
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from .base_collector import BaseCollector


class SubdomainCollector(BaseCollector):
    """Collector for subdomain discovery using multiple techniques"""
    
    def __init__(self, domain, config, logger):
        super().__init__(domain, config, logger)
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = self.timeout / 2  # Faster for subdomain checks
        self.resolver.lifetime = self.timeout / 2
        
        # Common subdomain wordlist
        self.common_subdomains = [
            'www', 'mail', 'ftp', 'localhost', 'webmail', 'smtp', 'pop', 'ns1', 'webdisk',
            'ns2', 'cpanel', 'whm', 'autodiscover', 'autoconfig', 'support', 'dev', 'test',
            'staging', 'admin', 'api', 'blog', 'shop', 'store', 'mobile', 'm', 'forum',
            'community', 'help', 'docs', 'wiki', 'news', 'media', 'static', 'assets',
            'cdn', 'images', 'img', 'video', 'videos', 'download', 'downloads', 'files',
            'secure', 'vpn', 'ftp2', 'ns3', 'ns4', 'dns', 'search', 'portal', 'web',
            'direct', 'server', 'host', 'remote', 'mx', 'email', 'imap', 'pop3', 'exchange',
            'owa', 'webview', 'preview', 'beta', 'alpha', 'demo', 'old', 'new', 'backup',
            'git', 'svn', 'cvs', 'repo', 'repository', 'code', 'build', 'ci', 'jenkins',
            'app', 'apps', 'application', 'service', 'services', 'api2', 'v1', 'v2',
            'dashboard', 'panel', 'control', 'manage', 'manager', 'status', 'monitor',
            'stats', 'analytics', 'metrics', 'logs', 'log', 'report', 'reports'
        ]
    
    def collect(self):
        """Discover subdomains using multiple techniques"""
        self.log_start("subdomain discovery")
        
        try:
            discovered_subdomains = set()
            
            # Add any subdomains already discovered by other collectors
            discovered_subdomains.update(self.discovered_data.get('subdomains', set()))
            
            # Method 1: DNS brute force
            brute_force_results = self._dns_brute_force()
            discovered_subdomains.update(brute_force_results)
            
            # Method 2: Certificate transparency (if not done by cert collector)
            ct_results = self._certificate_transparency_search()
            discovered_subdomains.update(ct_results)
            
            # Method 3: Search engine queries (limited to avoid being blocked)
            if not self.is_quick_scan():
                search_results = self._search_engine_discovery()
                discovered_subdomains.update(search_results)
            
            # Method 4: Zone transfer attempt
            zone_transfer_results = self._attempt_zone_transfer()
            discovered_subdomains.update(zone_transfer_results)
            
            # Method 5: Reverse DNS on discovered IPs
            reverse_dns_results = self._reverse_dns_discovery()
            discovered_subdomains.update(reverse_dns_results)
            
            # Validate and verify discovered subdomains
            verified_subdomains = self._verify_subdomains(discovered_subdomains)
            
            result = {
                "total_discovered": len(verified_subdomains),
                "subdomains": sorted(list(verified_subdomains)),
                "discovery_methods": {
                    "dns_brute_force": len(brute_force_results),
                    "certificate_transparency": len(ct_results),
                    "search_engines": len(search_results) if not self.is_quick_scan() else 0,
                    "zone_transfer": len(zone_transfer_results),
                    "reverse_dns": len(reverse_dns_results)
                }
            }
            
            # Update discovered data for other collectors
            self.discovered_data['subdomains'].update(verified_subdomains)
            
            self.log_success("subdomain discovery", len(verified_subdomains))
            return self.format_success_result(result)
            
        except Exception as e:
            return self.handle_error("subdomain discovery", e)
    
    def _dns_brute_force(self):
        """Brute force DNS lookups for common subdomains"""
        discovered = set()
        
        def check_subdomain(subdomain):
            full_domain = f"{subdomain}.{self.domain}"
            try:
                # Try A record
                answers = self.resolver.resolve(full_domain, 'A')
                return full_domain
            except Exception:
                try:
                    # Try AAAA record
                    answers = self.resolver.resolve(full_domain, 'AAAA')
                    return full_domain
                except Exception:
                    try:
                        # Try CNAME record
                        answers = self.resolver.resolve(full_domain, 'CNAME')
                        return full_domain
                    except Exception:
                        return None
        
        # Use threading for concurrent DNS lookups
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_subdomain = {
                executor.submit(check_subdomain, sub): sub 
                for sub in self.common_subdomains
            }
            
            for future in as_completed(future_to_subdomain):
                result = future.result()
                if result:
                    discovered.add(result)
        
        return discovered
    
    def _certificate_transparency_search(self):
        """Search certificate transparency logs for subdomains"""
        discovered = set()
        
        try:
            # Query crt.sh for subdomains
            url = f"https://crt.sh/?q=%.{self.domain}&output=json"
            response = requests.get(url, timeout=self.timeout)
            
            if response.status_code == 200 and response.text.strip():
                data = response.json()
                
                for entry in data[:100]:  # Limit results
                    name_value = entry.get('name_value', '')
                    if name_value:
                        # Parse multiple names (newline separated)
                        names = [n.strip() for n in name_value.split('\n') if n.strip()]
                        for name in names:
                            if self._is_valid_subdomain(name):
                                discovered.add(name.lower())
                    
                    # Also check common_name
                    common_name = entry.get('common_name', '')
                    if common_name and self._is_valid_subdomain(common_name):
                        discovered.add(common_name.lower())
        
        except Exception as e:
            self.logger.debug(f"Certificate transparency search failed: {e}")
        
        return discovered
    
    def _search_engine_discovery(self):
        """Use search engines to find subdomains (very limited to avoid blocking)"""
        discovered = set()
        
        try:
            # Simple Google search for site:domain.com
            search_query = f"site:{self.domain}"
            
            # Note: This is very basic and may not work reliably
            # In a production environment, you'd want to use proper APIs
            headers = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            }
            
            # Minimal search to avoid being blocked
            url = f"https://www.google.com/search?q={search_query}&num=10"
            
            try:
                response = requests.get(url, headers=headers, timeout=self.timeout)
                if response.status_code == 200:
                    # Very basic extraction - not reliable
                    import re
                    subdomain_pattern = r'https?://([a-zA-Z0-9.-]+\.' + re.escape(self.domain) + r')'
                    matches = re.findall(subdomain_pattern, response.text)
                    
                    for match in matches:
                        if self._is_valid_subdomain(match):
                            discovered.add(match.lower())
            
            except Exception:
                pass  # Search engines often block automated requests
            
            # Rate limiting
            time.sleep(2)
        
        except Exception as e:
            self.logger.debug(f"Search engine discovery failed: {e}")
        
        return discovered
    
    def _attempt_zone_transfer(self):
        """Attempt DNS zone transfer (usually fails but worth trying)"""
        discovered = set()
        
        try:
            # Get name servers for the domain
            ns_answers = self.resolver.resolve(self.domain, 'NS')
            
            for ns in ns_answers:
                try:
                    # Attempt zone transfer
                    zone = dns.zone.from_xfr(
                        dns.query.xfr(str(ns), self.domain, timeout=self.timeout)
                    )
                    
                    # Extract all names from the zone
                    for name in zone.nodes.keys():
                        if name != dns.name.root:
                            full_name = f"{name}.{self.domain}"
                            if self._is_valid_subdomain(full_name):
                                discovered.add(full_name.lower())
                    
                    break  # If one works, we don't need to try others
                    
                except Exception:
                    continue  # Try next name server
        
        except Exception as e:
            self.logger.debug(f"Zone transfer attempt failed: {e}")
        
        return discovered
    
    def _reverse_dns_discovery(self):
        """Perform reverse DNS on IP ranges to find subdomains"""
        discovered = set()
        
        try:
            # Get IP addresses from discovered data
            ip_addresses = list(self.discovered_data.get('ip_addresses', set()))
            
            for ip in ip_addresses[:5]:  # Limit to first 5 IPs
                try:
                    # Get the IP range (simple approach - same /24 network)
                    ip_parts = ip.split('.')
                    if len(ip_parts) == 4:
                        base_ip = '.'.join(ip_parts[:3])
                        
                        # Check a few IPs in the same subnet
                        for i in [1, 2, 3, 4, 5, 10, 20, 50, 100, 200, 254]:
                            try:
                                test_ip = f"{base_ip}.{i}"
                                reverse_name = dns.reversename.from_address(test_ip)
                                answers = self.resolver.resolve(reverse_name, 'PTR')
                                
                                for answer in answers:
                                    hostname = str(answer).rstrip('.')
                                    if self._is_valid_subdomain(hostname):
                                        discovered.add(hostname.lower())
                                
                            except Exception:
                                continue
                
                except Exception:
                    continue
        
        except Exception as e:
            self.logger.debug(f"Reverse DNS discovery failed: {e}")
        
        return discovered
    
    def _verify_subdomains(self, subdomains):
        """Verify that discovered subdomains actually resolve"""
        verified = set()
        
        def verify_subdomain(subdomain):
            try:
                # Try to resolve the subdomain
                self.resolver.resolve(subdomain, 'A')
                return subdomain
            except Exception:
                try:
                    self.resolver.resolve(subdomain, 'AAAA')
                    return subdomain
                except Exception:
                    try:
                        self.resolver.resolve(subdomain, 'CNAME')
                        return subdomain
                    except Exception:
                        return None
        
        # Verify subdomains concurrently
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_subdomain = {
                executor.submit(verify_subdomain, sub): sub 
                for sub in subdomains
            }
            
            for future in as_completed(future_to_subdomain):
                result = future.result()
                if result:
                    verified.add(result)
        
        return verified
    
    def _is_valid_subdomain(self, hostname):
        """Check if hostname is a valid subdomain of our target domain"""
        if not hostname:
            return False
        
        hostname = hostname.lower().strip()
        
        # Remove wildcard prefix
        if hostname.startswith('*.'):
            hostname = hostname[2:]
        
        # Check if it's our target domain or a subdomain
        return (hostname == self.domain or 
                hostname.endswith(f'.{self.domain}'))