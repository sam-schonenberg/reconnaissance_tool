#!/usr/bin/env python3
"""
Text Report Generator

Generates comprehensive human-readable text reports from reconnaissance data.
"""

import datetime
from .base_reporter import BaseReporter


class TextReporter(BaseReporter):
    """Generator for comprehensive text reports"""
    
    def generate_report(self, report_data):
        """Generate comprehensive text report"""
        report_path = self.output_dir / "comprehensive_report.txt"
        
        with open(report_path, 'w', encoding='utf-8') as f:
            # Header
            self._write_header(f, report_data)
            
            # Executive Summary
            self._write_executive_summary(f, report_data)
            
            # WHOIS Information
            self._write_whois_section(f, report_data)
            
            # DNS Information
            self._write_dns_section(f, report_data)
            
            # SSL/TLS Certificates
            self._write_certificate_section(f, report_data)
            
            # HTTP Analysis
            self._write_http_section(f, report_data)
            
            # Technology Stack
            self._write_technology_section(f, report_data)
            
            # Subdomains
            self._write_subdomain_section(f, report_data)
            
            # Port Scanning Results
            self._write_port_section(f, report_data)
            
            # Security Analysis
            self._write_security_section(f, report_data)
            
            # Contact Information
            self._write_contact_section(f, report_data)
            
            # External API Results
            self._write_api_section(f, report_data)
            
            # Footer
            self._write_footer(f, report_data)
        
        self.logger.info(f"Text report generated: {report_path}")
    
    def _write_header(self, f, report_data):
        """Write report header"""
        f.write("=" * 80 + "\n")
        f.write("COMPREHENSIVE PASSIVE RECONNAISSANCE REPORT\n")
        f.write("=" * 80 + "\n")
        f.write(f"Target Domain: {report_data['domain']}\n")
        f.write(f"Generated: {datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC\n")
        f.write(f"Timestamp: {report_data['timestamp']}\n")
        f.write("=" * 80 + "\n\n")
    
    def _write_executive_summary(self, f, report_data):
        """Write executive summary"""
        f.write("EXECUTIVE SUMMARY\n")
        f.write("-" * 40 + "\n")
        
        # Basic statistics
        subdomains_count = len(report_data.get('subdomains', []))
        emails_count = len(report_data.get('emails', []))
        ips_count = len(report_data.get('ip_addresses', []))
        
        f.write(f"Total Subdomains Discovered: {subdomains_count}\n")
        f.write(f"Email Addresses Found: {emails_count}\n")
        f.write(f"IP Addresses Identified: {ips_count}\n")
        
        # Security summary
        results = report_data.get('results', {})
        if 'analysis' in results and 'security' in results['analysis']:
            security_analysis = results['analysis']['security']
            overall_score = security_analysis.get('overall_score', 'N/A')
            security_grade = security_analysis.get('security_grade', 'N/A')
            f.write(f"Security Score: {overall_score}/100 (Grade: {security_grade})\n")
        
        # Data collection status
        f.write("\nData Collection Status:\n")
        for collector_name, collector_data in results.items():
            if collector_name == 'analysis':
                continue
            status = "✓ Success" if not isinstance(collector_data, dict) or 'error' not in collector_data else "✗ Failed"
            f.write(f"  {collector_name.title()}: {status}\n")
        
        f.write("\n")
    
    def _write_whois_section(self, f, report_data):
        """Write WHOIS information section"""
        f.write("WHOIS INFORMATION\n")
        f.write("-" * 40 + "\n")
        
        whois_data = report_data.get('results', {}).get('whois', {})
        
        if isinstance(whois_data, dict) and 'error' not in whois_data:
            data = whois_data.get('data', {})
            
            # Key WHOIS fields
            whois_fields = {
                'domain_name': 'Domain Name',
                'registrar': 'Registrar',
                'creation_date': 'Created',
                'expiration_date': 'Expires',
                'updated_date': 'Updated',
                'organization': 'Organization',
                'country': 'Country',
                'dnssec': 'DNSSEC'
            }
            
            for field, label in whois_fields.items():
                value = data.get(field)
                if value:
                    f.write(f"{label}: {value}\n")
            
            # Name servers
            name_servers = data.get('name_servers', [])
            if name_servers:
                f.write("Name Servers:\n")
                for ns in name_servers:
                    f.write(f"  {ns}\n")
            
            # Status
            status = data.get('status', [])
            if status:
                f.write("Status:\n")
                for s in status:
                    f.write(f"  {s}\n")
        
        else:
            error_msg = whois_data.get('error', 'WHOIS lookup failed')
            f.write(f"Error: {error_msg}\n")
        
        f.write("\n")
    
    def _write_dns_section(self, f, report_data):
        """Write DNS records section"""
        f.write("DNS RECORDS\n")
        f.write("-" * 40 + "\n")
        
        dns_data = report_data.get('results', {}).get('dns', {})
        
        if isinstance(dns_data, dict) and 'error' not in dns_data:
            data = dns_data.get('data', {})
            records = data.get('records', {})
            
            # Standard DNS records
            for record_type, record_list in records.items():
                if isinstance(record_list, list) and record_list:
                    f.write(f"{record_type} Records:\n")
                    for record in record_list:
                        f.write(f"  {record}\n")
                elif isinstance(record_list, str):
                    f.write(f"{record_type} Records: {record_list}\n")
                f.write("\n")
            
            # Email security records
            email_security = data.get('email_security', {})
            if email_security:
                f.write("Email Security Records:\n")
                for record_type, record_value in email_security.items():
                    f.write(f"  {record_type}: {record_value}\n")
                f.write("\n")
            
            # DNS analysis
            analysis = data.get('analysis', {})
            if analysis:
                issues = analysis.get('issues', [])
                if issues:
                    f.write("DNS Issues Found:\n")
                    for issue in issues:
                        f.write(f"  • {issue}\n")
                
                recommendations = analysis.get('recommendations', [])
                if recommendations:
                    f.write("DNS Recommendations:\n")
                    for rec in recommendations:
                        f.write(f"  • {rec}\n")
                f.write("\n")
        
        else:
            error_msg = dns_data.get('error', 'DNS lookup failed')
            f.write(f"Error: {error_msg}\n\n")
    
    def _write_certificate_section(self, f, report_data):
        """Write SSL/TLS certificate section"""
        f.write("SSL/TLS CERTIFICATES\n")
        f.write("-" * 40 + "\n")
        
        cert_data = report_data.get('results', {}).get('cert', {})
        
        if isinstance(cert_data, dict) and 'error' not in cert_data:
            data = cert_data.get('data', {})
            certificates = data.get('certificates', {})
            
            for port_key, cert_info in certificates.items():
                if isinstance(cert_info, dict) and 'error' not in cert_info:
                    port = cert_info.get('port', 'Unknown')
                    f.write(f"Port {port} Certificate:\n")
                    f.write(f"  Subject: {cert_info.get('subject', 'N/A')}\n")
                    f.write(f"  Issuer: {cert_info.get('issuer', 'N/A')}\n")
                    f.write(f"  Valid From: {cert_info.get('not_before', 'N/A')}\n")
                    f.write(f"  Valid Until: {cert_info.get('not_after', 'N/A')}\n")
                    f.write(f"  Serial Number: {cert_info.get('serial_number', 'N/A')}\n")
                    f.write(f"  Signature Algorithm: {cert_info.get('signature_algorithm', 'N/A')}\n")
                    f.write(f"  Key Size: {cert_info.get('key_size', 'N/A')} bits\n")
                    f.write(f"  TLS Version: {cert_info.get('tls_version', 'N/A')}\n")
                    
                    # Subject Alternative Names
                    sans = cert_info.get('subject_alt_names', [])
                    if sans:
                        f.write(f"  Subject Alt Names: {', '.join(sans)}\n")
                    
                    f.write("\n")
            
            # Certificate transparency
            ct_data = data.get('certificate_transparency', {})
            if isinstance(ct_data, dict) and 'total_certificates' in ct_data:
                total_certs = ct_data['total_certificates']
                f.write(f"Certificate Transparency: {total_certs} certificates found in logs\n\n")
        
        else:
            error_msg = cert_data.get('error', 'Certificate analysis failed')
            f.write(f"Error: {error_msg}\n\n")
    
    def _write_http_section(self, f, report_data):
        """Write HTTP analysis section"""
        f.write("HTTP ANALYSIS\n")
        f.write("-" * 40 + "\n")
        
        http_data = report_data.get('results', {}).get('http', {})
        
        if isinstance(http_data, dict) and 'error' not in http_data:
            data = http_data.get('data', {})
            
            # URL analysis
            url_analysis = data.get('url_analysis', {})
            for url, url_info in url_analysis.items():
                if isinstance(url_info, dict) and 'error' not in url_info:
                    f.write(f"URL: {url}\n")
                    f.write(f"  Status: {url_info.get('status_code', 'N/A')}\n")
                    f.write(f"  Final URL: {url_info.get('final_url', 'N/A')}\n")
                    f.write(f"  Server: {url_info.get('server_info', {}).get('server', 'N/A')}\n")
                    f.write(f"  Response Time: {url_info.get('response_time_ms', 'N/A')} ms\n")
                    
                    # Content analysis
                    content_analysis = url_info.get('content_analysis', {})
                    if content_analysis:
                        title = content_analysis.get('title', '')
                        if title:
                            f.write(f"  Page Title: {title}\n")
                    
                    f.write("\n")
            
            # Security headers
            security_headers = data.get('security_headers', {})
            if security_headers:
                f.write("Security Headers:\n")
                headers = security_headers.get('headers', {})
                for header, value in headers.items():
                    f.write(f"  {header}: {value[:100]}...\n" if len(str(value)) > 100 else f"  {header}: {value}\n")
                
                missing_headers = security_headers.get('missing_headers', [])
                if missing_headers:
                    f.write(f"  Missing Headers: {', '.join(missing_headers)}\n")
                f.write("\n")
            
            # Endpoint discovery
            endpoint_discovery = data.get('endpoint_discovery', {})
            accessible_endpoints = [path for path, info in endpoint_discovery.items() 
                                   if isinstance(info, dict) and info.get('accessible')]
            if accessible_endpoints:
                f.write("Accessible Endpoints:\n")
                for endpoint in accessible_endpoints:
                    f.write(f"  {endpoint}\n")
                f.write("\n")
        
        else:
            error_msg = http_data.get('error', 'HTTP analysis failed')
            f.write(f"Error: {error_msg}\n\n")
    
    def _write_technology_section(self, f, report_data):
        """Write technology detection section"""
        f.write("TECHNOLOGY STACK\n")
        f.write("-" * 40 + "\n")
        
        tech_data = report_data.get('results', {}).get('tech', {})
        
        if isinstance(tech_data, dict) and 'error' not in tech_data:
            data = tech_data.get('data', {})
            summary = data.get('summary', {})
            
            # Technology categories
            tech_categories = [
                ('web_servers', 'Web Servers'),
                ('programming_languages', 'Programming Languages'),
                ('frameworks', 'Frameworks'),
                ('cms', 'Content Management Systems'),
                ('javascript_libraries', 'JavaScript Libraries'),
                ('css_frameworks', 'CSS Frameworks'),
                ('analytics', 'Analytics'),
                ('cdn_services', 'CDN Services'),
                ('databases', 'Databases')
            ]
            
            for category, label in tech_categories:
                technologies = summary.get(category, [])
                if technologies:
                    f.write(f"{label}:\n")
                    for tech in technologies:
                        f.write(f"  • {tech}\n")
                    f.write("\n")
        
        else:
            error_msg = tech_data.get('error', 'Technology detection failed')
            f.write(f"Error: {error_msg}\n\n")
    
    def _write_subdomain_section(self, f, report_data):
        """Write subdomain discovery section"""
        f.write("DISCOVERED SUBDOMAINS\n")
        f.write("-" * 40 + "\n")
        
        subdomains = report_data.get('subdomains', [])
        
        if subdomains:
            f.write(f"Total Subdomains Found: {len(subdomains)}\n\n")
            
            # Group subdomains by type
            www_subdomains = [s for s in subdomains if s.startswith('www.')]
            mail_subdomains = [s for s in subdomains if 'mail' in s]
            api_subdomains = [s for s in subdomains if 'api' in s]
            dev_subdomains = [s for s in subdomains if any(keyword in s for keyword in ['dev', 'test', 'staging'])]
            
            # Write categorized subdomains
            categories = [
                (www_subdomains, "Web Subdomains"),
                (mail_subdomains, "Mail-related Subdomains"),
                (api_subdomains, "API Subdomains"),
                (dev_subdomains, "Development/Testing Subdomains")
            ]
            
            for subdomain_list, category_name in categories:
                if subdomain_list:
                    f.write(f"{category_name}:\n")
                    for subdomain in sorted(subdomain_list):
                        f.write(f"  • {subdomain}\n")
                    f.write("\n")
            
            # Write all subdomains
            f.write("All Discovered Subdomains:\n")
            for subdomain in sorted(subdomains):
                f.write(f"  • {subdomain}\n")
        else:
            f.write("No subdomains discovered\n")
        
        f.write("\n")
    
    def _write_port_section(self, f, report_data):
        """Write port scanning results section"""
        f.write("PORT SCANNING RESULTS\n")
        f.write("-" * 40 + "\n")
        
        port_data = report_data.get('results', {}).get('port', {})
        
        if isinstance(port_data, dict) and 'error' not in port_data:
            data = port_data.get('data', {})
            open_ports = data.get('open_ports', {})
            
            if open_ports:
                total_open = data.get('total_open_ports', 0)
                f.write(f"Total Open Ports: {total_open}\n\n")
                
                for ip, ports in open_ports.items():
                    f.write(f"IP Address: {ip}\n")
                    for port_info in ports:
                        port = port_info.get('port')
                        service = port_info.get('service', 'unknown')
                        banner = port_info.get('banner', '')
                        
                        f.write(f"  Port {port}/{service}")
                        if banner:
                            f.write(f" - {banner[:50]}...")
                        f.write("\n")
                    f.write("\n")
                
                # Security analysis
                analysis = data.get('analysis', {})
                if analysis:
                    security_issues = analysis.get('security_issues', [])
                    if security_issues:
                        f.write("Security Issues:\n")
                        for issue in security_issues:
                            f.write(f"  • {issue.get('issue', 'Unknown issue')}\n")
                        f.write("\n")
            else:
                f.write("No open ports found or scanning failed\n")
        else:
            error_msg = port_data.get('error', 'Port scanning failed')
            f.write(f"Error: {error_msg}\n")
        
        f.write("\n")
    
    def _write_security_section(self, f, report_data):
        """Write security analysis section"""
        f.write("SECURITY ANALYSIS\n")
        f.write("-" * 40 + "\n")
        
        results = report_data.get('results', {})
        if 'analysis' in results and 'security' in results['analysis']:
            security_analysis = results['analysis']['security']
            
            # Overall security score
            overall_score = security_analysis.get('overall_score', 'N/A')
            security_grade = security_analysis.get('security_grade', 'N/A')
            f.write(f"Overall Security Score: {overall_score}/100 (Grade: {security_grade})\n\n")
            
            # Security issues
            security_issues = security_analysis.get('security_issues', [])
            if security_issues:
                f.write("Security Issues:\n")
                for issue in security_issues:
                    f.write(f"  • {issue}\n")
                f.write("\n")
            
            # Warnings
            warnings = security_analysis.get('warnings', [])
            if warnings:
                f.write("Security Warnings:\n")
                for warning in warnings:
                    f.write(f"  • {warning}\n")
                f.write("\n")
            
            # Recommendations
            recommendations = security_analysis.get('recommendations', [])
            if recommendations:
                f.write("Security Recommendations:\n")
                for rec in recommendations:
                    f.write(f"  • {rec}\n")
                f.write("\n")
            
            # Category breakdown
            categories = security_analysis.get('categories', {})
            if categories:
                f.write("Security Analysis by Category:\n")
                for category, cat_analysis in categories.items():
                    if isinstance(cat_analysis, dict):
                        score = cat_analysis.get('score', 'N/A')
                        f.write(f"  {category.replace('_', ' ').title()}: {score}/100\n")
                f.write("\n")
        else:
            f.write("Security analysis not available\n\n")
    
    def _write_contact_section(self, f, report_data):
        """Write contact information section"""
        f.write("CONTACT INFORMATION\n")
        f.write("-" * 40 + "\n")
        
        emails = report_data.get('emails', [])
        
        if emails:
            f.write(f"Email Addresses Found ({len(emails)}):\n")
            for email in sorted(emails):
                f.write(f"  • {email}\n")
            f.write("\n")
            
            # Email domain analysis
            email_domains = {}
            for email in emails:
                if '@' in email:
                    domain = email.split('@')[1].lower()
                    email_domains[domain] = email_domains.get(domain, 0) + 1
            
            if len(email_domains) > 1:
                f.write("Email Domains:\n")
                for domain, count in sorted(email_domains.items(), key=lambda x: x[1], reverse=True):
                    f.write(f"  • {domain}: {count} address(es)\n")
                f.write("\n")
        else:
            f.write("No email addresses discovered\n\n")
    
    def _write_api_section(self, f, report_data):
        """Write external API results section"""
        f.write("EXTERNAL API RESULTS\n")
        f.write("-" * 40 + "\n")
        
        api_data = report_data.get('results', {}).get('api', {})
        
        if isinstance(api_data, dict) and 'error' not in api_data:
            data = api_data.get('data', {})
            
            # VirusTotal results
            if 'virustotal' in data:
                vt_data = data['virustotal']
                if isinstance(vt_data, dict) and 'error' not in vt_data:
                    f.write("VirusTotal Analysis:\n")
                    f.write(f"  Reputation Score: {vt_data.get('reputation', 'N/A')}\n")
                    f.write(f"  Harmless: {vt_data.get('harmless', 0)}\n")
                    f.write(f"  Malicious: {vt_data.get('malicious', 0)}\n")
                    f.write(f"  Suspicious: {vt_data.get('suspicious', 0)}\n")
                    
                    categories = vt_data.get('categories', {})
                    if categories:
                        f.write(f"  Categories: {', '.join(categories.keys())}\n")
                    f.write("\n")
            
            # Shodan results
            if 'shodan' in data:
                shodan_data = data['shodan']
                for ip, ip_data in shodan_data.items():
                    if isinstance(ip_data, dict) and 'error' not in ip_data:
                        f.write(f"Shodan Results for {ip}:\n")
                        f.write(f"  Organization: {ip_data.get('organization', 'N/A')}\n")
                        f.write(f"  ISP: {ip_data.get('isp', 'N/A')}\n")
                        f.write(f"  Country: {ip_data.get('country', 'N/A')}\n")
                        f.write(f"  Open Ports: {', '.join(map(str, ip_data.get('ports', [])))}\n")
                        
                        vulnerabilities = ip_data.get('vulnerabilities', [])
                        if vulnerabilities:
                            f.write(f"  Vulnerabilities: {len(vulnerabilities)} found\n")
                        f.write("\n")
            
            # SecurityTrails results
            if 'securitytrails' in data:
                st_data = data['securitytrails']
                if isinstance(st_data, dict) and 'error' not in st_data:
                    f.write("SecurityTrails Analysis:\n")
                    
                    domain_info = st_data.get('domain_info', {})
                    if domain_info:
                        f.write(f"  Alexa Rank: {domain_info.get('alexa_rank', 'N/A')}\n")
                        f.write(f"  Subdomain Count: {domain_info.get('subdomain_count', 'N/A')}\n")
                    
                    subdomains_info = st_data.get('subdomains', {})
                    if subdomains_info:
                        f.write(f"  Discovered Subdomains: {subdomains_info.get('count', 0)}\n")
                    f.write("\n")
            
            # Other API results can be added here
            
        else:
            error_msg = api_data.get('error', 'API data not available')
            f.write(f"API Results: {error_msg}\n\n")
    
    def _write_footer(self, f, report_data):
        """Write report footer"""
        f.write("=" * 80 + "\n")
        f.write("REPORT COMPLETED\n")
        f.write("=" * 80 + "\n")
        f.write(f"Report generated at: {datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC\n")
        f.write(f"Target domain: {report_data['domain']}\n")
        f.write("This report contains publicly available information gathered through passive reconnaissance.\n")
        f.write("=" * 80 + "\n")