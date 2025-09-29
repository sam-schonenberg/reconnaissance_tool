#!/usr/bin/env python3
"""
Security Analyzer

Analyzes collected data for security issues and vulnerabilities:
- SSL/TLS configuration analysis
- DNS security assessment
- HTTP security headers evaluation
- Port exposure analysis
- Overall security scoring
"""

from datetime import datetime, timedelta


class SecurityAnalyzer:
    """Analyzer for security-related findings"""
    
    def __init__(self, config, logger):
        self.config = config
        self.logger = logger
    
    def analyze(self, results, discovered_data):
        """Perform comprehensive security analysis"""
        analysis = {
            "overall_score": 100,
            "security_issues": [],
            "warnings": [],
            "recommendations": [],
            "categories": {}
        }
        
        # Analyze different security aspects
        analysis["categories"]["ssl_tls"] = self._analyze_ssl_tls(results.get("cert", {}))
        analysis["categories"]["dns_security"] = self._analyze_dns_security(results.get("dns", {}))
        analysis["categories"]["http_security"] = self._analyze_http_security(results.get("http", {}))
        analysis["categories"]["port_security"] = self._analyze_port_security(results.get("port", {}))
        analysis["categories"]["domain_security"] = self._analyze_domain_security(results.get("whois", {}))
        
        # API-based security analysis
        if "api" in results:
            analysis["categories"]["threat_intelligence"] = self._analyze_threat_intelligence(results["api"])
        
        # Calculate overall score and compile issues
        self._compile_security_findings(analysis)
        
        return analysis
    
    def _analyze_ssl_tls(self, cert_data):
        """Analyze SSL/TLS security configuration"""
        ssl_analysis = {
            "score": 100,
            "issues": [],
            "warnings": [],
            "recommendations": []
        }
        
        if not isinstance(cert_data, dict) or "error" in cert_data:
            ssl_analysis["issues"].append("No SSL/TLS certificates found")
            ssl_analysis["score"] -= 50
            return ssl_analysis
        
        # Get the data portion
        data = cert_data.get("data", {})
        if not isinstance(data, dict):
            ssl_analysis["issues"].append("Invalid certificate data format")
            ssl_analysis["score"] -= 50
            return ssl_analysis
        
        certificates = data.get("certificates", {})
        
        for port_key, cert_info in certificates.items():
            if isinstance(cert_info, dict) and "error" not in cert_info:
                port = cert_info.get("port", "unknown")
                
                # Check certificate expiration
                if cert_info.get("is_expired", False):
                    ssl_analysis["issues"].append(f"Port {port}: Certificate is expired")
                    ssl_analysis["score"] -= 25
                elif cert_info.get("expires_in_days", 0) < 30:
                    ssl_analysis["warnings"].append(f"Port {port}: Certificate expires in {cert_info.get('expires_in_days')} days")
                    ssl_analysis["score"] -= 10
                
                # Check for self-signed certificates
                if cert_info.get("is_self_signed", False):
                    ssl_analysis["issues"].append(f"Port {port}: Self-signed certificate")
                    ssl_analysis["score"] -= 20
                
                # Check key size
                key_size = cert_info.get("key_size")
                if key_size and key_size < 2048:
                    ssl_analysis["issues"].append(f"Port {port}: Weak key size ({key_size} bits)")
                    ssl_analysis["score"] -= 15
                
                # Check signature algorithm
                sig_alg = cert_info.get("signature_algorithm", "").lower()
                if "sha1" in sig_alg:
                    ssl_analysis["issues"].append(f"Port {port}: Weak signature algorithm (SHA-1)")
                    ssl_analysis["score"] -= 15
                elif "md5" in sig_alg:
                    ssl_analysis["issues"].append(f"Port {port}: Very weak signature algorithm (MD5)")
                    ssl_analysis["score"] -= 25
                
                # Check TLS version
                tls_version = cert_info.get("tls_version", "")
                if "SSLv" in tls_version or "TLSv1.0" in tls_version or "TLSv1.1" in tls_version:
                    ssl_analysis["issues"].append(f"Port {port}: Outdated TLS version ({tls_version})")
                    ssl_analysis["score"] -= 20
                
                # Check cipher suite
                cipher = cert_info.get("cipher_suite")
                if cipher and isinstance(cipher, tuple) and len(cipher) > 0:
                    cipher_name = cipher[0].lower()
                    if "rc4" in cipher_name or "des" in cipher_name:
                        ssl_analysis["issues"].append(f"Port {port}: Weak cipher suite")
                        ssl_analysis["score"] -= 15
        
        # Recommendations
        if ssl_analysis["issues"]:
            ssl_analysis["recommendations"].append("Review SSL/TLS configuration and update certificates")
        if ssl_analysis["warnings"]:
            ssl_analysis["recommendations"].append("Monitor certificate expiration dates")
        
        return ssl_analysis
    
    def _analyze_dns_security(self, dns_data):
        """Analyze DNS security configuration"""
        dns_analysis = {
            "score": 100,
            "issues": [],
            "warnings": [],
            "recommendations": []
        }
        
        if not isinstance(dns_data, dict) or "error" in dns_data:
            dns_analysis["issues"].append("DNS analysis failed")
            dns_analysis["score"] -= 20
            return dns_analysis
        
        # Get the data portion
        data = dns_data.get("data", {})
        if not isinstance(data, dict):
            dns_analysis["issues"].append("Invalid DNS data format")
            dns_analysis["score"] -= 20
            return dns_analysis
        
        records = data.get("records", {})
        email_security = data.get("email_security", {})
        
        # Check for SPF record
        spf_record = email_security.get("SPF", "Not found")
        if spf_record == "Not found":
            dns_analysis["issues"].append("No SPF record found")
            dns_analysis["recommendations"].append("Add SPF record to prevent email spoofing")
            dns_analysis["score"] -= 15
        elif "~all" not in spf_record and "-all" not in spf_record:
            dns_analysis["warnings"].append("SPF record may be too permissive")
            dns_analysis["score"] -= 5
        
        # Check for DMARC record
        dmarc_record = email_security.get("DMARC", "Not found")
        if dmarc_record == "Not found":
            dns_analysis["issues"].append("No DMARC record found")
            dns_analysis["recommendations"].append("Add DMARC record for email authentication")
            dns_analysis["score"] -= 15
        elif "p=none" in dmarc_record.lower():
            dns_analysis["warnings"].append("DMARC policy is set to 'none' (monitoring only)")
            dns_analysis["score"] -= 5
        
        # Check for DKIM
        dkim_records = email_security.get("DKIM", "Not found")
        if dkim_records == "Not found":
            dns_analysis["warnings"].append("No DKIM records found")
            dns_analysis["recommendations"].append("Configure DKIM for email authentication")
            dns_analysis["score"] -= 10
        
        # Check for CAA record
        caa_records = records.get("CAA", "No records found")
        if caa_records in ["No records found", "NXDOMAIN"]:
            dns_analysis["warnings"].append("No CAA record found")
            dns_analysis["recommendations"].append("Add CAA record to control certificate issuance")
            dns_analysis["score"] -= 10
        
        return dns_analysis
    
    def _analyze_http_security(self, http_data):
        """Analyze HTTP security headers and configuration"""
        http_analysis = {
            "score": 100,
            "issues": [],
            "warnings": [],
            "recommendations": []
        }
        
        if not isinstance(http_data, dict) or "error" in http_data:
            http_analysis["issues"].append("HTTP analysis failed")
            http_analysis["score"] -= 20
            return http_analysis
        
        # Get the data portion
        data = http_data.get("data", {})
        if not isinstance(data, dict):
            http_analysis["issues"].append("Invalid HTTP data format")
            http_analysis["score"] -= 20
            return http_analysis
        
        security_headers = data.get("security_headers", {})
        
        if "analysis" in security_headers:
            sec_analysis = security_headers["analysis"]
            if isinstance(sec_analysis, dict):
                http_analysis["score"] = sec_analysis.get("score", 100)
                http_analysis["issues"].extend(sec_analysis.get("issues", []))
                http_analysis["recommendations"].extend(sec_analysis.get("recommendations", []))
        
        # Additional HTTP security checks
        url_analysis = data.get("url_analysis", {})
        
        for url, url_info in url_analysis.items():
            if isinstance(url_info, dict) and "error" not in url_info:
                # Check for HTTP to HTTPS redirection
                if url.startswith("http://") and url_info.get("final_url", "").startswith("http://"):
                    http_analysis["issues"].append("No HTTP to HTTPS redirection found")
                    http_analysis["score"] -= 15
                
                # Check cookie security
                cookies = url_info.get("cookies", [])
                for cookie in cookies:
                    if not cookie.get("secure", False):
                        http_analysis["warnings"].append(f"Insecure cookie found: {cookie.get('name')}")
                        http_analysis["score"] -= 5
                    
                    if not cookie.get("httponly", False):
                        http_analysis["warnings"].append(f"Cookie without HttpOnly flag: {cookie.get('name')}")
                        http_analysis["score"] -= 3
        
        return http_analysis
    
    def _analyze_port_security(self, port_data):
        """Analyze open ports for security risks"""
        port_analysis = {
            "score": 100,
            "issues": [],
            "warnings": [],
            "recommendations": []
        }
        
        if not isinstance(port_data, dict) or "error" in port_data:
            port_analysis["warnings"].append("Port scan data not available")
            return port_analysis
        
        # Get the data portion
        data = port_data.get("data", {})
        if not isinstance(data, dict):
            port_analysis["warnings"].append("Invalid port data format")
            return port_analysis
        
        open_ports = data.get("open_ports", {})
        
        # Define risky ports
        risky_ports = {
            21: "FTP - Insecure protocol",
            23: "Telnet - Insecure protocol",
            135: "RPC - Windows service exposure",
            139: "NetBIOS - File sharing exposure",
            445: "SMB - File sharing exposure",
            1433: "SQL Server - Database exposure",
            3306: "MySQL - Database exposure",
            3389: "RDP - Remote desktop exposure",
            5432: "PostgreSQL - Database exposure",
            5900: "VNC - Remote desktop exposure"
        }
        
        # Analyze each IP's open ports
        for ip, ports in open_ports.items():
            if isinstance(ports, list):
                for port_info in ports:
                    if isinstance(port_info, dict):
                        port = port_info.get("port")
                        
                        if port in risky_ports:
                            port_analysis["issues"].append(f"Risky service on {ip}:{port} - {risky_ports[port]}")
                            port_analysis["score"] -= 15
                        
                        # Check for unusual high ports
                        if port and port > 8080 and port not in [8443, 9000, 9443]:
                            port_analysis["warnings"].append(f"Unusual high port open: {ip}:{port}")
                            port_analysis["score"] -= 3
        
        # Check analysis from port collector
        if "analysis" in data:
            port_scan_analysis = data["analysis"]
            if isinstance(port_scan_analysis, dict):
                security_issues = port_scan_analysis.get("security_issues", [])
                
                for issue in security_issues:
                    if isinstance(issue, dict):
                        port_analysis["issues"].append(f"Port security issue: {issue.get('issue', 'Unknown')}")
                        port_analysis["score"] -= 10
        
        return port_analysis
    
    def _analyze_domain_security(self, whois_data):
        """Analyze domain registration security"""
        domain_analysis = {
            "score": 100,
            "issues": [],
            "warnings": [],
            "recommendations": []
        }
        
        if not isinstance(whois_data, dict) or "error" in whois_data:
            domain_analysis["warnings"].append("WHOIS data not available")
            return domain_analysis
        
        # Get the data portion
        data = whois_data.get("data", {})
        if not isinstance(data, dict):
            domain_analysis["warnings"].append("Invalid WHOIS data format")
            return domain_analysis
        
        # Check domain expiration
        expiration_date = data.get("expiration_date")
        if expiration_date:
            try:
                if isinstance(expiration_date, str):
                    exp_date = datetime.fromisoformat(expiration_date.replace('Z', '+00:00'))
                else:
                    exp_date = expiration_date
                
                days_until_expiry = (exp_date - datetime.now()).days
                
                if days_until_expiry < 30:
                    domain_analysis["issues"].append(f"Domain expires in {days_until_expiry} days")
                    domain_analysis["score"] -= 20
                elif days_until_expiry < 90:
                    domain_analysis["warnings"].append(f"Domain expires in {days_until_expiry} days")
                    domain_analysis["score"] -= 5
                    
            except Exception:
                pass
        
        # Check for domain privacy
        registrar = data.get("registrar", "").lower()
        if "privacy" in registrar or "private" in registrar:
            domain_analysis["recommendations"].append("Domain privacy protection is enabled")
        
        # Check DNSSEC status
        dnssec = data.get("dnssec")
        if dnssec and "unsigned" in str(dnssec).lower():
            domain_analysis["warnings"].append("DNSSEC not enabled")
            domain_analysis["recommendations"].append("Consider enabling DNSSEC")
            domain_analysis["score"] -= 10
        
        return domain_analysis
    
    def _analyze_threat_intelligence(self, api_data):
        """Analyze threat intelligence from external APIs"""
        threat_analysis = {
            "score": 100,
            "issues": [],
            "warnings": [],
            "recommendations": []
        }
        
        if not isinstance(api_data, dict) or "error" in api_data:
            return threat_analysis
        
        # Get the data portion
        data = api_data.get("data", {})
        if not isinstance(data, dict):
            return threat_analysis
        
        # VirusTotal analysis
        if "virustotal" in data:
            vt_data = data["virustotal"]
            if isinstance(vt_data, dict) and "error" not in vt_data:
                malicious = vt_data.get("malicious", 0)
                suspicious = vt_data.get("suspicious", 0)
                reputation = vt_data.get("reputation", 0)
                
                if malicious > 0:
                    threat_analysis["issues"].append(f"VirusTotal: {malicious} security vendors flagged as malicious")
                    threat_analysis["score"] -= 30
                
                if suspicious > 0:
                    threat_analysis["warnings"].append(f"VirusTotal: {suspicious} security vendors flagged as suspicious")
                    threat_analysis["score"] -= 15
                
                if reputation < 0:
                    threat_analysis["warnings"].append(f"VirusTotal: Negative reputation score ({reputation})")
                    threat_analysis["score"] -= 10
        
        # Shodan analysis
        if "shodan" in data:
            shodan_data = data["shodan"]
            if isinstance(shodan_data, dict):
                for ip, ip_data in shodan_data.items():
                    if isinstance(ip_data, dict) and "error" not in ip_data:
                        vulnerabilities = ip_data.get("vulnerabilities", [])
                        if vulnerabilities:
                            threat_analysis["issues"].append(f"Shodan: {len(vulnerabilities)} known vulnerabilities for {ip}")
                            threat_analysis["score"] -= len(vulnerabilities) * 5
        
        return threat_analysis
    
    def _compile_security_findings(self, analysis):
        """Compile findings from all categories into overall analysis"""
        total_score = 0
        total_categories = 0
        
        categories = analysis.get("categories", {})
        if not isinstance(categories, dict):
            self.logger.warning("Categories is not a dictionary, cannot compile findings")
            return analysis
        
        for category, cat_analysis in categories.items():
            if isinstance(cat_analysis, dict):
                score = cat_analysis.get("score", 100)
                total_score += score
                total_categories += 1
                
                # Compile issues and recommendations
                analysis["security_issues"].extend([
                    f"[{category.upper()}] {issue}" 
                    for issue in cat_analysis.get("issues", [])
                ])
                
                analysis["warnings"].extend([
                    f"[{category.upper()}] {warning}" 
                    for warning in cat_analysis.get("warnings", [])
                ])
                
                analysis["recommendations"].extend([
                    f"[{category.upper()}] {rec}" 
                    for rec in cat_analysis.get("recommendations", [])
                ])
        
        # Calculate overall score
        if total_categories > 0:
            analysis["overall_score"] = round(total_score / total_categories, 1)
        
        # Assign security grade
        score = analysis["overall_score"]
        if score >= 90:
            analysis["security_grade"] = "A"
        elif score >= 80:
            analysis["security_grade"] = "B"
        elif score >= 70:
            analysis["security_grade"] = "C"
        elif score >= 60:
            analysis["security_grade"] = "D"
        else:
            analysis["security_grade"] = "F"
        
        return analysis