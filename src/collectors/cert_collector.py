#!/usr/bin/env python3
"""
SSL/TLS Certificate Collector

Collects SSL/TLS certificate information including:
- Certificate details and chain analysis
- Subject Alternative Names (SANs)
- Certificate transparency logs
- Multiple port analysis
"""

import socket
import ssl
import requests
import json
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from .base_collector import BaseCollector


class CertCollector(BaseCollector):
    """Collector for SSL/TLS certificate information"""
    
    def __init__(self, domain, config, logger):
        super().__init__(domain, config, logger)
        self.common_tls_ports = [443, 8443, 993, 995, 465, 587, 636, 989, 990]
    
    def collect(self):
        """Collect SSL/TLS certificate information"""
        self.log_start("SSL/TLS certificate analysis")
        
        try:
            result = {}
            
            # Collect certificates from multiple ports
            result['certificates'] = self._collect_certificates()
            
            # Collect certificate transparency data
            result['certificate_transparency'] = self._collect_cert_transparency()
            
            # Extract subdomains from SANs
            subdomains = self._extract_subdomains_from_certs(result)
            if subdomains:
                result['subdomains'] = subdomains
                self.discovered_data['subdomains'].update(subdomains)
            
            # Analyze certificate security
            result['security_analysis'] = self._analyze_certificate_security(result)
            
            self.log_success("SSL/TLS certificate analysis")
            return self.format_success_result(result)
            
        except Exception as e:
            return self.handle_error("SSL/TLS certificate analysis", e)
    
    def _collect_certificates(self):
        """Collect certificates from multiple ports"""
        certificates = {}
        
        def analyze_port(port):
            return self._analyze_certificate_on_port(port)
        
        # Use threading for concurrent port analysis
        with ThreadPoolExecutor(max_workers=5) as executor:
            future_to_port = {executor.submit(analyze_port, port): port for port in self.common_tls_ports}
            
            for future in as_completed(future_to_port):
                port = future_to_port[future]
                try:
                    cert_info = future.result()
                    if cert_info and 'error' not in cert_info:
                        certificates[f"port_{port}"] = cert_info
                except Exception as e:
                    self.logger.debug(f"Certificate analysis failed for port {port}: {e}")
        
        return certificates
    
    def _analyze_certificate_on_port(self, port):
        """Analyze certificate on a specific port"""
        try:
            context = ssl.create_default_context()
            
            with socket.create_connection((self.domain, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=self.domain) as ssock:
                    # Get peer certificate
                    der_cert = ssock.getpeercert(binary_form=True)
                    cert = x509.load_der_x509_certificate(der_cert, default_backend())
                    
                    # Get certificate chain
                    cert_chain = ssock.getpeercert_chain() if hasattr(ssock, 'getpeercert_chain') else []
                    
                    cert_info = {
                        "port": port,
                        "subject": cert.subject.rfc4514_string(),
                        "issuer": cert.issuer.rfc4514_string(),
                        "serial_number": hex(cert.serial_number),
                        "version": cert.version.name,
                        "not_before": cert.not_valid_before.isoformat(),
                        "not_after": cert.not_valid_after.isoformat(),
                        "signature_algorithm": cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "Unknown",
                        "public_key_algorithm": cert.public_key().__class__.__name__,
                        "subject_alt_names": [],
                        "key_size": None,
                        "fingerprint_sha256": cert.fingerprint(x509.hashes.SHA256()).hex(),
                        "is_ca": False,
                        "chain_length": len(cert_chain),
                        "tls_version": ssock.version(),
                        "cipher_suite": ssock.cipher(),
                        "extensions": {}
                    }
                    
                    # Get key size if available
                    try:
                        public_key = cert.public_key()
                        if hasattr(public_key, 'key_size'):
                            cert_info["key_size"] = public_key.key_size
                    except Exception:
                        pass
                    
                    # Extract Subject Alternative Names
                    try:
                        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                        sans = san_ext.value.get_values_for_type(x509.DNSName)
                        cert_info["subject_alt_names"] = list(sans)
                    except x509.ExtensionNotFound:
                        pass
                    except Exception as e:
                        self.logger.debug(f"Error extracting SANs: {e}")
                    
                    # Check if it's a CA certificate
                    try:
                        basic_constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints)
                        cert_info["is_ca"] = basic_constraints.value.ca
                    except x509.ExtensionNotFound:
                        pass
                    
                    # Extract other certificate extensions
                    for ext in cert.extensions:
                        try:
                            ext_name = ext.oid._name if hasattr(ext.oid, '_name') else str(ext.oid)
                            cert_info["extensions"][ext_name] = str(ext.value)[:200]  # Limit length
                        except Exception:
                            continue
                    
                    # Calculate validity period
                    now = datetime.utcnow()
                    cert_info["is_expired"] = now > cert.not_valid_after
                    cert_info["expires_in_days"] = (cert.not_valid_after - now).days
                    cert_info["is_self_signed"] = cert.issuer == cert.subject
                    
                    return cert_info
                    
        except Exception as e:
            return {"port": port, "error": f"Certificate analysis failed: {str(e)}"}
    
    def _collect_cert_transparency(self):
        """Collect certificate transparency information from crt.sh"""
        try:
            # Query crt.sh for certificate transparency logs
            queries = [
                f"%25{self.domain}",  # Wildcard search
                f"{self.domain}",     # Exact match
                f"%.{self.domain}"    # Subdomain search
            ]
            
            all_certs = []
            seen_fingerprints = set()
            
            for query in queries:
                try:
                    url = f"https://crt.sh/?q={query}&output=json"
                    response = requests.get(url, timeout=self.timeout)
                    
                    if response.status_code == 200 and response.text.strip():
                        data = response.json()
                        
                        for item in data[:50]:  # Limit to first 50 results
                            fingerprint = item.get('id')
                            if fingerprint in seen_fingerprints:
                                continue
                            seen_fingerprints.add(fingerprint)
                            
                            cert_entry = {
                                "id": item.get("id"),
                                "issuer_ca_id": item.get("issuer_ca_id"),
                                "issuer_name": item.get("issuer_name"),
                                "common_name": item.get("common_name"),
                                "name_value": item.get("name_value"),
                                "not_before": item.get("not_before"),
                                "not_after": item.get("not_after"),
                                "serial_number": item.get("serial_number"),
                                "entry_timestamp": item.get("entry_timestamp")
                            }
                            all_certs.append(cert_entry)
                    
                    self.rate_limit(1)  # Rate limiting for crt.sh
                    
                except Exception as e:
                    self.logger.debug(f"Error querying crt.sh with {query}: {e}")
                    continue
            
            return {
                "total_certificates": len(all_certs),
                "certificates": sorted(all_certs, key=lambda x: x.get("not_before", ""), reverse=True)
            }
            
        except Exception as e:
            return {"error": f"Certificate transparency lookup failed: {str(e)}"}
    
    def _extract_subdomains_from_certs(self, cert_data):
        """Extract subdomains from certificate SANs and CT logs"""
        subdomains = set()
        
        # Extract from current certificates
        certificates = cert_data.get('certificates', {})
        for cert_info in certificates.values():
            if isinstance(cert_info, dict) and 'subject_alt_names' in cert_info:
                for san in cert_info['subject_alt_names']:
                    if self._is_valid_subdomain(san):
                        subdomains.add(san)
        
        # Extract from certificate transparency logs
        ct_data = cert_data.get('certificate_transparency', {})
        if 'certificates' in ct_data:
            for cert in ct_data['certificates']:
                # Extract from name_value field
                name_value = cert.get('name_value', '')
                if name_value:
                    # Parse multiple names (separated by newlines)
                    names = [n.strip() for n in name_value.split('\n') if n.strip()]
                    for name in names:
                        if self._is_valid_subdomain(name):
                            subdomains.add(name)
                
                # Extract from common_name
                common_name = cert.get('common_name', '')
                if common_name and self._is_valid_subdomain(common_name):
                    subdomains.add(common_name)
        
        return sorted(list(subdomains))
    
    def _is_valid_subdomain(self, domain_name):
        """Check if a domain name is a valid subdomain of our target"""
        if not domain_name:
            return False
        
        domain_name = domain_name.lower().strip()
        
        # Remove wildcard prefix
        if domain_name.startswith('*.'):
            domain_name = domain_name[2:]
        
        # Check if it's our target domain or a subdomain
        return domain_name == self.domain or domain_name.endswith(f'.{self.domain}')
    
    def _analyze_certificate_security(self, cert_data):
        """Analyze certificate security configuration"""
        analysis = {
            "issues": [],
            "warnings": [],
            "recommendations": [],
            "security_score": 100
        }
        
        certificates = cert_data.get('certificates', {})
        
        for port_key, cert_info in certificates.items():
            if isinstance(cert_info, dict) and 'error' not in cert_info:
                port = cert_info.get('port', 'unknown')
                
                # Check expiration
                if cert_info.get('is_expired', False):
                    analysis['issues'].append(f"Port {port}: Certificate is expired")
                    analysis['security_score'] -= 30
                elif cert_info.get('expires_in_days', 0) < 30:
                    analysis['warnings'].append(f"Port {port}: Certificate expires in {cert_info.get('expires_in_days')} days")
                    analysis['security_score'] -= 10
                
                # Check if self-signed
                if cert_info.get('is_self_signed', False):
                    analysis['issues'].append(f"Port {port}: Self-signed certificate detected")
                    analysis['security_score'] -= 25
                
                # Check key size
                key_size = cert_info.get('key_size')
                if key_size and key_size < 2048:
                    analysis['issues'].append(f"Port {port}: Weak key size ({key_size} bits)")
                    analysis['security_score'] -= 20
                
                # Check signature algorithm
                sig_alg = cert_info.get('signature_algorithm', '').lower()
                if 'sha1' in sig_alg:
                    analysis['issues'].append(f"Port {port}: Weak signature algorithm (SHA-1)")
                    analysis['security_score'] -= 15
                
                # Check for wildcard certificates
                subject_alt_names = cert_info.get('subject_alt_names', [])
                if any(san.startswith('*.') for san in subject_alt_names):
                    analysis['recommendations'].append(f"Port {port}: Wildcard certificate detected - ensure proper validation")
        
        return analysis