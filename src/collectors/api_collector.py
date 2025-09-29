#!/usr/bin/env python3
"""
External API Integrations Collector

Integrates with external security and intelligence APIs:
- VirusTotal for domain reputation
- Shodan for infrastructure scanning
- SecurityTrails for historical DNS data
- URLScan.io for website analysis
- Censys for certificate and host data
- Hunter.io for email discovery
"""

import requests
import base64
import dns.resolver
from .base_collector import BaseCollector


class ApiCollector(BaseCollector):
    """Collector for external API integrations"""
    
    def __init__(self, domain, config, logger):
        super().__init__(domain, config, logger)
        
        # API configuration
        self.apis = {
            'virustotal': {
                'key': config.get('VIRUSTOTAL_API_KEY'),
                'base_url': 'https://www.virustotal.com/api/v3',
                'rate_limit': 1  # requests per second
            },
            'shodan': {
                'key': config.get('SHODAN_API_KEY'),
                'base_url': 'https://api.shodan.io',
                'rate_limit': 1
            },
            'securitytrails': {
                'key': config.get('SECURITYTRAILS_API_KEY'),
                'base_url': 'https://api.securitytrails.com/v1',
                'rate_limit': 1
            },
            'urlscan': {
                'key': config.get('URLSCAN_API_KEY'),
                'base_url': 'https://urlscan.io/api/v1',
                'rate_limit': 2
            },
            'censys': {
                'key': config.get('CENSYS_API_KEY'),  # Single API key for individual users
                'base_url': 'https://search.censys.io/api/v2',
                'rate_limit': 1
            },
            'hunter': {
                'key': config.get('HUNTER_API_KEY'),
                'base_url': 'https://api.hunter.io/v2',
                'rate_limit': 1
            }
        }
    
    def collect(self):
        """Collect data from external APIs"""
        self.log_start("external API collection")
        
        try:
            result = {}
            
            # VirusTotal domain analysis
            if self.apis['virustotal']['key']:
                result['virustotal'] = self._virustotal_lookup()
            
            # Shodan host information
            if self.apis['shodan']['key']:
                result['shodan'] = self._shodan_lookup()
            
            # SecurityTrails DNS history
            if self.apis['securitytrails']['key']:
                result['securitytrails'] = self._securitytrails_lookup()
            
            # URLScan.io website analysis
            if self.apis['urlscan']['key']:
                result['urlscan'] = self._urlscan_lookup()
            
            # Censys certificate and host data
            if self.apis['censys']['key']:
                result['censys'] = self._censys_lookup()
            
            # Hunter.io email discovery
            if self.apis['hunter']['key']:
                result['hunter'] = self._hunter_lookup()
            
            if not result:
                return self.format_success_result({
                    "message": "No API keys configured",
                    "available_apis": list(self.apis.keys())
                })
            
            self.log_success("external API collection", len(result))
            return self.format_success_result(result)
            
        except Exception as e:
            return self.handle_error("external API collection", e)
    
    def _virustotal_lookup(self):
        """Query VirusTotal for domain reputation and analysis"""
        try:
            headers = {'x-apikey': self.apis['virustotal']['key']}
            
            # Domain analysis
            url = f"{self.apis['virustotal']['base_url']}/domains/{self.domain}"
            response = requests.get(url, headers=headers, timeout=self.timeout)
            
            if response.status_code == 200:
                data = response.json()
                attributes = data.get('data', {}).get('attributes', {})
                
                result = {
                    "reputation": attributes.get('reputation', 0),
                    "harmless": attributes.get('last_analysis_stats', {}).get('harmless', 0),
                    "malicious": attributes.get('last_analysis_stats', {}).get('malicious', 0),
                    "suspicious": attributes.get('last_analysis_stats', {}).get('suspicious', 0),
                    "undetected": attributes.get('last_analysis_stats', {}).get('undetected', 0),
                    "categories": attributes.get('categories', {}),
                    "popularity_ranks": attributes.get('popularity_ranks', {}),
                    "last_dns_records": attributes.get('last_dns_records', []),
                    "whois": attributes.get('whois', ''),
                    "creation_date": attributes.get('creation_date'),
                    "last_modification_date": attributes.get('last_modification_date')
                }
                
                self.rate_limit(1)  # VT rate limiting
                return result
                
            else:
                return {"error": f"VirusTotal API returned status {response.status_code}"}
                
        except Exception as e:
            return {"error": f"VirusTotal lookup failed: {str(e)}"}
    
    def _shodan_lookup(self):
        """Query Shodan for host information"""
        try:
            # Get IP address first
            ip_addresses = list(self.discovered_data.get('ip_addresses', set()))
            
            if not ip_addresses:
                # Resolve domain to IP
                try:
                    resolver = dns.resolver.Resolver()
                    answers = resolver.resolve(self.domain, 'A')
                    ip_addresses = [str(answer) for answer in answers]
                except Exception:
                    return {"error": "Could not resolve domain to IP address"}
            
            results = {}
            
            for ip in ip_addresses[:2]:  # Limit to first 2 IPs
                try:
                    url = f"{self.apis['shodan']['base_url']}/shodan/host/{ip}?key={self.apis['shodan']['key']}"
                    response = requests.get(url, timeout=self.timeout)
                    
                    if response.status_code == 200:
                        data = response.json()
                        
                        results[ip] = {
                            "ip": ip,
                            "hostnames": data.get('hostnames', []),
                            "organization": data.get('org', ''),
                            "isp": data.get('isp', ''),
                            "country": data.get('country_name', ''),
                            "city": data.get('city', ''),
                            "asn": data.get('asn', ''),
                            "ports": data.get('ports', []),
                            "vulnerabilities": list(data.get('vulns', [])),
                            "tags": data.get('tags', []),
                            "last_update": data.get('last_update'),
                            "services_count": len(data.get('data', []))
                        }
                        
                        # Extract service information
                        services = []
                        for service in data.get('data', [])[:5]:  # Limit to first 5 services
                            service_info = {
                                "port": service.get('port'),
                                "protocol": service.get('transport'),
                                "service": service.get('_shodan', {}).get('module'),
                                "banner": service.get('data', '')[:200],  # Limit banner length
                                "timestamp": service.get('timestamp')
                            }
                            services.append(service_info)
                        
                        results[ip]["services"] = services
                    
                    else:
                        results[ip] = {"error": f"Shodan API returned status {response.status_code}"}
                    
                    self.rate_limit(1)  # Shodan rate limiting
                    
                except Exception as e:
                    results[ip] = {"error": f"Shodan lookup failed for {ip}: {str(e)}"}
            
            return results
            
        except Exception as e:
            return {"error": f"Shodan lookup failed: {str(e)}"}
    
    def _securitytrails_lookup(self):
        """Query SecurityTrails for historical DNS data"""
        try:
            headers = {'APIKEY': self.apis['securitytrails']['key']}
            
            results = {}
            
            # Domain general info
            url = f"{self.apis['securitytrails']['base_url']}/domain/{self.domain}"
            response = requests.get(url, headers=headers, timeout=self.timeout)
            
            if response.status_code == 200:
                data = response.json()
                results['domain_info'] = {
                    "alexa_rank": data.get('alexa_rank'),
                    "apex_domain": data.get('apex_domain'),
                    "hostname": data.get('hostname'),
                    "subdomain_count": data.get('subdomain_count', 0)
                }
            
            self.rate_limit(1)
            
            # Subdomain discovery
            url = f"{self.apis['securitytrails']['base_url']}/domain/{self.domain}/subdomains"
            response = requests.get(url, headers=headers, timeout=self.timeout)
            
            if response.status_code == 200:
                data = response.json()
                subdomains = data.get('subdomains', [])
                
                # Add discovered subdomains to our collection
                full_subdomains = [f"{sub}.{self.domain}" for sub in subdomains]
                self.discovered_data['subdomains'].update(full_subdomains)
                
                results['subdomains'] = {
                    "count": len(subdomains),
                    "list": subdomains[:50]  # Limit output
                }
            
            self.rate_limit(1)
            
            # Historical DNS records
            url = f"{self.apis['securitytrails']['base_url']}/history/{self.domain}/dns/a"
            response = requests.get(url, headers=headers, timeout=self.timeout)
            
            if response.status_code == 200:
                data = response.json()
                results['historical_dns'] = {
                    "record_count": len(data.get('records', [])),
                    "records": data.get('records', [])[:10]  # Limit to recent 10
                }
            
            return results
            
        except Exception as e:
            return {"error": f"SecurityTrails lookup failed: {str(e)}"}
    
    def _urlscan_lookup(self):
        """Query URLScan.io for website analysis"""
        try:
            headers = {'API-Key': self.apis['urlscan']['key']}
            
            # Search for existing scans
            search_url = f"{self.apis['urlscan']['base_url']}/search/"
            params = {'q': f'domain:{self.domain}', 'size': 10}
            
            response = requests.get(search_url, headers=headers, params=params, timeout=self.timeout)
            
            if response.status_code == 200:
                data = response.json()
                results = data.get('results', [])
                
                scan_results = []
                for scan in results[:5]:  # Limit to 5 most recent scans
                    scan_info = {
                        "scan_id": scan.get('_id'),
                        "url": scan.get('page', {}).get('url'),
                        "domain": scan.get('page', {}).get('domain'),
                        "country": scan.get('page', {}).get('country'),
                        "server": scan.get('page', {}).get('server'),
                        "ip": scan.get('page', {}).get('ip'),
                        "date": scan.get('task', {}).get('time'),
                        "screenshot": scan.get('screenshot'),
                        "malicious": scan.get('stats', {}).get('malicious', 0),
                        "suspicious": scan.get('stats', {}).get('suspicious', 0)
                    }
                    scan_results.append(scan_info)
                
                return {
                    "total_scans": len(results),
                    "recent_scans": scan_results
                }
            
            else:
                return {"error": f"URLScan API returned status {response.status_code}"}
                
        except Exception as e:
            return {"error": f"URLScan lookup failed: {str(e)}"}
    
    def _censys_lookup(self):
        """Query Censys for certificate and host data"""
        try:
            # For individual users, use API key authentication
            headers = {
                'Authorization': f"Bearer {self.apis['censys']['key']}",
                'Content-Type': 'application/json'
            }
            
            results = {}
            
            # Search for certificates
            search_url = f"{self.apis['censys']['base_url']}/certificates/search"
            query_data = {
                'q': self.domain,
                'per_page': 10
            }
            
            response = requests.post(search_url, headers=headers, json=query_data, timeout=self.timeout)
            
            if response.status_code == 200:
                data = response.json()
                certificates = []
                
                for cert in data.get('result', {}).get('hits', []):
                    cert_info = {
                        "fingerprint": cert.get('fingerprint_sha256'),
                        "names": cert.get('names', []),
                        "issuer": cert.get('parsed', {}).get('issuer_dn'),
                        "subject": cert.get('parsed', {}).get('subject_dn'),
                        "valid_from": cert.get('parsed', {}).get('validity', {}).get('start'),
                        "valid_to": cert.get('parsed', {}).get('validity', {}).get('end'),
                        "key_algorithm": cert.get('parsed', {}).get('subject_key_info', {}).get('key_algorithm', {}).get('name')
                    }
                    certificates.append(cert_info)
                
                results['certificates'] = {
                    "total": data.get('result', {}).get('total', 0),
                    "certificates": certificates
                }
            elif response.status_code == 401:
                return {"error": "Censys API authentication failed - check API key"}
            else:
                results['certificates'] = {"error": f"Censys certificates API returned status {response.status_code}"}
            
            self.rate_limit(1)
            
            # Search for hosts
            search_url = f"{self.apis['censys']['base_url']}/hosts/search"
            query_data = {
                'q': self.domain,
                'per_page': 5
            }
            
            response = requests.post(search_url, headers=headers, json=query_data, timeout=self.timeout)
            
            if response.status_code == 200:
                data = response.json()
                hosts = []
                
                for host in data.get('result', {}).get('hits', []):
                    host_info = {
                        "ip": host.get('ip'),
                        "services": [service.get('service_name') for service in host.get('services', [])],
                        "location": host.get('location', {}),
                        "autonomous_system": host.get('autonomous_system', {}),
                        "last_updated": host.get('last_updated_at')
                    }
                    hosts.append(host_info)
                
                results['hosts'] = {
                    "total": data.get('result', {}).get('total', 0),
                    "hosts": hosts
                }
            elif response.status_code == 401:
                results['hosts'] = {"error": "Censys API authentication failed - check API key"}
            else:
                results['hosts'] = {"error": f"Censys hosts API returned status {response.status_code}"}
            
            return results
            
        except Exception as e:
            return {"error": f"Censys lookup failed: {str(e)}"}
    
    def _hunter_lookup(self):
        """Query Hunter.io for email discovery"""
        try:
            params = {
                'domain': self.domain,
                'api_key': self.apis['hunter']['key'],
                'limit': 10
            }
            
            url = f"{self.apis['hunter']['base_url']}/domain-search"
            response = requests.get(url, params=params, timeout=self.timeout)
            
            if response.status_code == 200:
                data = response.json()
                hunter_data = data.get('data', {})
                
                emails = []
                for email_info in hunter_data.get('emails', []):
                    emails.append({
                        "email": email_info.get('value'),
                        "type": email_info.get('type'),
                        "confidence": email_info.get('confidence'),
                        "first_name": email_info.get('first_name'),
                        "last_name": email_info.get('last_name'),
                        "position": email_info.get('position'),
                        "sources": len(email_info.get('sources', []))
                    })
                
                # Add discovered emails to our collection
                discovered_emails = [email['email'] for email in emails if email['email']]
                self.discovered_data['emails'].update(discovered_emails)
                
                return {
                    "domain": hunter_data.get('domain'),
                    "organization": hunter_data.get('organization'),
                    "email_count": len(emails),
                    "emails": emails,
                    "pattern": hunter_data.get('pattern'),
                    "disposable": hunter_data.get('disposable'),
                    "webmail": hunter_data.get('webmail'),
                    "accept_all": hunter_data.get('accept_all')
                }
            
            else:
                return {"error": f"Hunter.io API returned status {response.status_code}"}
                
        except Exception as e:
            return {"error": f"Hunter.io lookup failed: {str(e)}"}