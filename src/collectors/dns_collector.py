#!/usr/bin/env python3
"""
DNS Records Collector

Collects comprehensive DNS information including:
- A, AAAA, MX, NS, TXT, CNAME, SOA records
- SPF, DKIM, DMARC records
- CAA records for certificate authority authorization
- SRV records for service discovery
"""

import dns.resolver
import dns.reversename
import re
from .base_collector import BaseCollector


class DnsCollector(BaseCollector):
    """Collector for DNS records and related information"""
    
    def __init__(self, domain, config, logger):
        super().__init__(domain, config, logger)
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = self.timeout
        self.resolver.lifetime = self.timeout
    
    def collect(self):
        """Collect DNS records for the domain"""
        self.log_start("DNS record collection")
        
        try:
            result = {}
            
            # Collect standard DNS records
            result['records'] = self._collect_dns_records()
            
            # Collect email security records
            result['email_security'] = self._collect_email_security_records()
            
            # Collect reverse DNS for discovered IPs
            result['reverse_dns'] = self._collect_reverse_dns()
            
            # Extract IP addresses for other collectors
            ip_addresses = self._extract_ip_addresses(result['records'])
            if ip_addresses:
                result['ip_addresses'] = ip_addresses
                self.discovered_data['ip_addresses'].update(ip_addresses)
            
            # Analyze DNS configuration
            result['analysis'] = self._analyze_dns_config(result)
            
            self.log_success("DNS record collection")
            return self.format_success_result(result)
            
        except Exception as e:
            return self.handle_error("DNS record collection", e)
    
    def _collect_dns_records(self):
        """Collect standard DNS records"""
        record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA', 'CAA']
        records = {}
        
        for record_type in record_types:
            try:
                answers = self.resolver.resolve(self.domain, record_type)
                record_list = []
                
                for answer in answers:
                    record_text = answer.to_text()
                    record_list.append(record_text)
                
                records[record_type] = record_list
                
            except dns.resolver.NXDOMAIN:
                records[record_type] = "NXDOMAIN"
            except dns.resolver.NoAnswer:
                records[record_type] = "No records found"
            except Exception as e:
                records[record_type] = f"Error: {str(e)}"
        
        # Collect SRV records for common services
        srv_services = [
            '_http._tcp', '_https._tcp', '_ftp._tcp', '_ssh._tcp',
            '_smtp._tcp', '_pop3._tcp', '_imap._tcp',
            '_sip._tcp', '_sips._tcp', '_xmpp-server._tcp'
        ]
        
        srv_records = {}
        for service in srv_services:
            try:
                srv_domain = f"{service}.{self.domain}"
                answers = self.resolver.resolve(srv_domain, 'SRV')
                srv_records[service] = [answer.to_text() for answer in answers]
            except Exception:
                # SRV records are optional, so we don't log errors
                continue
        
        if srv_records:
            records['SRV'] = srv_records
        
        return records
    
    def _collect_email_security_records(self):
        """Collect email security related DNS records"""
        email_security = {}
        
        # SPF Record (TXT record with v=spf1)
        try:
            txt_answers = self.resolver.resolve(self.domain, 'TXT')
            for answer in txt_answers:
                txt_record = answer.to_text().strip('"')
                if txt_record.startswith('v=spf1'):
                    email_security['SPF'] = txt_record
                    break
        except Exception:
            email_security['SPF'] = "Not found"
        
        # DMARC Record
        try:
            dmarc_domain = f"_dmarc.{self.domain}"
            answers = self.resolver.resolve(dmarc_domain, 'TXT')
            for answer in answers:
                txt_record = answer.to_text().strip('"')
                if txt_record.startswith('v=DMARC1'):
                    email_security['DMARC'] = txt_record
                    break
        except Exception:
            email_security['DMARC'] = "Not found"
        
        # Common DKIM selectors
        dkim_selectors = ['default', 'google', 'k1', 'k2', 'mail', 'email', 'selector1', 'selector2']
        dkim_records = {}
        
        for selector in dkim_selectors:
            try:
                dkim_domain = f"{selector}._domainkey.{self.domain}"
                answers = self.resolver.resolve(dkim_domain, 'TXT')
                for answer in answers:
                    txt_record = answer.to_text().strip('"')
                    if 'k=' in txt_record or 'p=' in txt_record:
                        dkim_records[selector] = txt_record
                        break
            except Exception:
                continue
        
        if dkim_records:
            email_security['DKIM'] = dkim_records
        else:
            email_security['DKIM'] = "Not found"
        
        return email_security
    
    def _collect_reverse_dns(self):
        """Collect reverse DNS for discovered IP addresses"""
        reverse_dns = {}
        
        # Get IPs from current DNS records first
        ip_addresses = set()
        
        try:
            # A records
            a_answers = self.resolver.resolve(self.domain, 'A')
            for answer in a_answers:
                ip_addresses.add(str(answer))
        except Exception:
            pass
        
        try:
            # AAAA records
            aaaa_answers = self.resolver.resolve(self.domain, 'AAAA')
            for answer in aaaa_answers:
                ip_addresses.add(str(answer))
        except Exception:
            pass
        
        # Perform reverse DNS lookups
        for ip in ip_addresses:
            try:
                reverse_name = dns.reversename.from_address(ip)
                answers = self.resolver.resolve(reverse_name, 'PTR')
                reverse_dns[ip] = [str(answer) for answer in answers]
            except Exception:
                reverse_dns[ip] = "No PTR record"
        
        return reverse_dns
    
    def _extract_ip_addresses(self, records):
        """Extract IP addresses from DNS records"""
        ip_addresses = []
        
        # A records
        if 'A' in records and isinstance(records['A'], list):
            ip_addresses.extend(records['A'])
        
        # AAAA records
        if 'AAAA' in records and isinstance(records['AAAA'], list):
            ip_addresses.extend(records['AAAA'])
        
        return ip_addresses
    
    def _analyze_dns_config(self, dns_data):
        """Analyze DNS configuration for potential issues"""
        analysis = {
            'issues': [],
            'recommendations': [],
            'security_score': 100
        }
        
        records = dns_data.get('records', {})
        email_security = dns_data.get('email_security', {})
        
        # Check for missing A record
        if 'A' not in records or records['A'] in ['NXDOMAIN', 'No records found']:
            analysis['issues'].append("No A record found")
            analysis['security_score'] -= 10
        
        # Check for SPF record
        if email_security.get('SPF') == "Not found":
            analysis['issues'].append("No SPF record found")
            analysis['recommendations'].append("Add SPF record to prevent email spoofing")
            analysis['security_score'] -= 15
        
        # Check for DMARC record
        if email_security.get('DMARC') == "Not found":
            analysis['issues'].append("No DMARC record found")
            analysis['recommendations'].append("Add DMARC record for email authentication")
            analysis['security_score'] -= 15
        
        # Check for CAA record
        if 'CAA' not in records or records['CAA'] in ['NXDOMAIN', 'No records found']:
            analysis['issues'].append("No CAA record found")
            analysis['recommendations'].append("Add CAA record to control certificate issuance")
            analysis['security_score'] -= 10
        
        # Check for multiple A records (load balancing or CDN)
        if 'A' in records and isinstance(records['A'], list) and len(records['A']) > 1:
            analysis['recommendations'].append("Multiple A records detected - ensure proper load balancing")
        
        # Check MX record configuration
        if 'MX' in records and isinstance(records['MX'], list):
            mx_priorities = []
            for mx in records['MX']:
                try:
                    priority = int(mx.split()[0])
                    mx_priorities.append(priority)
                except:
                    pass
            
            if len(set(mx_priorities)) == 1 and len(mx_priorities) > 1:
                analysis['recommendations'].append("Consider using different MX priorities for redundancy")
        
        return analysis