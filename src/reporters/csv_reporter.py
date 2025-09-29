#!/usr/bin/env python3
"""
CSV Report Generator

Generates structured CSV reports for data analysis and processing.
"""

import csv
import datetime
from .base_reporter import BaseReporter


class CsvReporter(BaseReporter):
    """Generator for CSV reports"""
    
    def generate_report(self, report_data):
        """Generate CSV summary report"""
        # Main summary report
        self._generate_summary_csv(report_data)
        
        # Detailed subdomain report
        if report_data.get('subdomains'):
            self._generate_subdomain_csv(report_data)
        
        # Email addresses report
        if report_data.get('emails'):
            self._generate_email_csv(report_data)
        
        # Port scanning report
        self._generate_port_csv(report_data)
        
        self.logger.info("CSV reports generated")
    
    def _generate_summary_csv(self, report_data):
        """Generate main summary CSV"""
        csv_path = self.output_dir / "data_summary.csv"
        
        with open(csv_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(["Category", "Subcategory", "Value", "Details", "Timestamp"])
            
            timestamp = datetime.datetime.utcnow().isoformat() + "Z"
            
            # Basic domain info
            writer.writerow(["Domain", "Target", report_data['domain'], "", timestamp])
            writer.writerow(["Domain", "Scan_Timestamp", report_data['timestamp'], "", timestamp])
            
            # Summary statistics
            writer.writerow(["Summary", "Subdomains_Found", len(report_data.get('subdomains', [])), "", timestamp])
            writer.writerow(["Summary", "Emails_Found", len(report_data.get('emails', [])), "", timestamp])
            writer.writerow(["Summary", "IPs_Found", len(report_data.get('ip_addresses', [])), "", timestamp])
            
            # WHOIS data
            self._write_whois_csv(writer, report_data, timestamp)
            
            # DNS records
            self._write_dns_csv(writer, report_data, timestamp)
            
            # Certificates
            self._write_certificates_csv(writer, report_data, timestamp)
            
            # Technology stack
            self._write_technology_csv(writer, report_data, timestamp)
            
            # Security analysis
            self._write_security_csv(writer, report_data, timestamp)
            
            # API results
            self._write_api_csv(writer, report_data, timestamp)
    
    def _write_whois_csv(self, writer, report_data, timestamp):
        """Write WHOIS data to CSV"""
        whois_data = self.safe_get_data(report_data, 'results', 'whois', 'data', default={})
        
        if whois_data and 'error' not in whois_data:
            whois_fields = [
                'domain_name', 'registrar', 'creation_date', 'expiration_date',
                'updated_date', 'organization', 'country', 'dnssec'
            ]
            
            for field in whois_fields:
                value = whois_data.get(field)
                if value:
                    writer.writerow(["WHOIS", field, str(value), "", timestamp])
            
            # Name servers
            name_servers = whois_data.get('name_servers', [])
            for i, ns in enumerate(name_servers):
                writer.writerow(["WHOIS", f"name_server_{i+1}", ns, "", timestamp])
    
    def _write_dns_csv(self, writer, report_data, timestamp):
        """Write DNS records to CSV"""
        dns_data = self.safe_get_data(report_data, 'results', 'dns', 'data', default={})
        
        if dns_data:
            records = dns_data.get('records', {})
            for record_type, record_list in records.items():
                if isinstance(record_list, list):
                    for i, record in enumerate(record_list):
                        writer.writerow(["DNS", f"{record_type}_{i+1}", record, record_type, timestamp])
                elif isinstance(record_list, str):
                    writer.writerow(["DNS", record_type, record_list, record_type, timestamp])
            
            # Email security records
            email_security = dns_data.get('email_security', {})
            for record_type, record_value in email_security.items():
                if record_value != "Not found":
                    writer.writerow(["DNS_Email_Security", record_type, record_value, "", timestamp])
    
    def _write_certificates_csv(self, writer, report_data, timestamp):
        """Write certificate data to CSV"""
        cert_data = self.safe_get_data(report_data, 'results', 'cert', 'data', default={})
        
        if cert_data:
            certificates = cert_data.get('certificates', {})
            for port_key, cert_info in certificates.items():
                if isinstance(cert_info, dict) and 'error' not in cert_info:
                    port = cert_info.get('port', 'unknown')
                    
                    cert_fields = [
                        ('subject', 'Subject'),
                        ('issuer', 'Issuer'),
                        ('not_before', 'Valid_From'),
                        ('not_after', 'Valid_Until'),
                        ('key_size', 'Key_Size'),
                        ('signature_algorithm', 'Signature_Algorithm'),
                        ('tls_version', 'TLS_Version')
                    ]
                    
                    for field, csv_name in cert_fields:
                        value = cert_info.get(field)
                        if value:
                            writer.writerow(["Certificate", f"{csv_name}_Port_{port}", str(value), f"Port {port}", timestamp])
    
    def _write_technology_csv(self, writer, report_data, timestamp):
        """Write technology stack to CSV"""
        tech_data = self.safe_get_data(report_data, 'results', 'tech', 'data', default={})
        
        if tech_data:
            summary = tech_data.get('summary', {})
            for category, tech_list in summary.items():
                if isinstance(tech_list, list):
                    for tech in tech_list:
                        writer.writerow(["Technology", category, tech, category, timestamp])
    
    def _write_security_csv(self, writer, report_data, timestamp):
        """Write security analysis to CSV"""
        security_data = self.safe_get_data(report_data, 'results', 'analysis', 'security', default={})
        
        if security_data:
            # Overall score
            overall_score = security_data.get('overall_score')
            security_grade = security_data.get('security_grade')
            
            if overall_score is not None:
                writer.writerow(["Security", "Overall_Score", overall_score, f"Grade: {security_grade}", timestamp])
            
            # Category scores
            categories = security_data.get('categories', {})
            for category, cat_analysis in categories.items():
                if isinstance(cat_analysis, dict):
                    score = cat_analysis.get('score')
                    if score is not None:
                        writer.writerow(["Security", f"{category}_Score", score, category, timestamp])
            
            # Issues and warnings
            issues = security_data.get('security_issues', [])
            for i, issue in enumerate(issues):
                writer.writerow(["Security", f"Issue_{i+1}", issue, "Security Issue", timestamp])
    
    def _write_api_csv(self, writer, report_data, timestamp):
        """Write API results to CSV"""
        api_data = self.safe_get_data(report_data, 'results', 'api', 'data', default={})
        
        if api_data:
            # VirusTotal
            vt_data = api_data.get('virustotal', {})
            if isinstance(vt_data, dict) and 'error' not in vt_data:
                vt_fields = ['reputation', 'harmless', 'malicious', 'suspicious', 'undetected']
                for field in vt_fields:
                    value = vt_data.get(field)
                    if value is not None:
                        writer.writerow(["VirusTotal", field, value, "VirusTotal Analysis", timestamp])
            
            # Shodan
            shodan_data = api_data.get('shodan', {})
            for ip, ip_data in shodan_data.items():
                if isinstance(ip_data, dict) and 'error' not in ip_data:
                    shodan_fields = ['organization', 'isp', 'country', 'city', 'asn']
                    for field in shodan_fields:
                        value = ip_data.get(field)
                        if value:
                            writer.writerow(["Shodan", f"{field}_{ip}", value, f"Shodan data for {ip}", timestamp])
    
    def _generate_subdomain_csv(self, report_data):
        """Generate detailed subdomain CSV"""
        csv_path = self.output_dir / "subdomains.csv"
        
        with open(csv_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(["Subdomain", "IP_Address", "CNAME", "Status", "Discovery_Method", "Timestamp"])
            
            timestamp = datetime.datetime.utcnow().isoformat() + "Z"
            
            for subdomain in sorted(report_data.get('subdomains', [])):
                # Basic entry - detailed resolution would require additional DNS lookups
                writer.writerow([subdomain, "", "", "Discovered", "Multiple Methods", timestamp])
    
    def _generate_email_csv(self, report_data):
        """Generate email addresses CSV"""
        csv_path = self.output_dir / "email_addresses.csv"
        
        with open(csv_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(["Email_Address", "Domain", "Source", "Timestamp"])
            
            timestamp = datetime.datetime.utcnow().isoformat() + "Z"
            
            for email in sorted(report_data.get('emails', [])):
                domain = email.split('@')[1] if '@' in email else ""
                writer.writerow([email, domain, "Multiple Sources", timestamp])
    
    def _generate_port_csv(self, report_data):
        """Generate port scanning results CSV"""
        csv_path = self.output_dir / "port_scan_results.csv"
        
        with open(csv_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(["IP_Address", "Port", "Protocol", "Service", "State", "Banner", "Timestamp"])
            
            timestamp = datetime.datetime.utcnow().isoformat() + "Z"
            
            port_data = self.safe_get_data(report_data, 'results', 'port', 'data', default={})
            open_ports = port_data.get('open_ports', {})
            
            for ip, ports in open_ports.items():
                for port_info in ports:
                    writer.writerow([
                        ip,
                        port_info.get('port', ''),
                        'TCP',  # Assuming TCP for now
                        port_info.get('service', 'unknown'),
                        port_info.get('state', 'open'),
                        self.truncate_text(port_info.get('banner', ''), 100),
                        timestamp
                    ])