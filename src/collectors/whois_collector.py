#!/usr/bin/env python3
"""
WHOIS Information Collector

Collects WHOIS information for the target domain including:
- Domain registration details
- Registrar information
- Name servers
- Contact information
- Registration dates
"""

import whois
import re
from .base_collector import BaseCollector


class WhoisCollector(BaseCollector):
    """Collector for WHOIS domain information"""
    
    def collect(self):
        """Collect WHOIS information for the domain"""
        self.log_start("WHOIS lookup")
        
        try:
            # Perform WHOIS lookup
            whois_data = whois.whois(self.domain)
            
            # Extract and normalize WHOIS information
            result = self._extract_whois_data(whois_data)
            
            # Extract emails for other collectors
            emails = self._extract_emails(result)
            if emails:
                result['emails'] = emails
                self.discovered_data['emails'].update(emails)
            
            self.log_success("WHOIS lookup", len(result))
            return self.format_success_result(result)
            
        except Exception as e:
            return self.handle_error("WHOIS lookup", e)
    
    def _extract_whois_data(self, whois_obj):
        """Extract and normalize WHOIS data"""
        result = {}
        
        # Domain name
        if hasattr(whois_obj, 'domain_name'):
            domain_name = whois_obj.domain_name
            if isinstance(domain_name, list):
                result['domain_name'] = domain_name[0] if domain_name else None
            else:
                result['domain_name'] = domain_name
        
        # Registrar
        if hasattr(whois_obj, 'registrar'):
            result['registrar'] = whois_obj.registrar
        
        # Registration dates
        date_fields = ['creation_date', 'expiration_date', 'updated_date']
        for field in date_fields:
            if hasattr(whois_obj, field):
                date_value = getattr(whois_obj, field)
                if isinstance(date_value, list):
                    result[field] = date_value[0] if date_value else None
                else:
                    result[field] = date_value
        
        # Name servers
        if hasattr(whois_obj, 'name_servers'):
            name_servers = whois_obj.name_servers
            if name_servers:
                if isinstance(name_servers, list):
                    result['name_servers'] = [ns.lower() for ns in name_servers if ns]
                else:
                    result['name_servers'] = [name_servers.lower()]
        
        # Status
        if hasattr(whois_obj, 'status'):
            status = whois_obj.status
            if isinstance(status, list):
                result['status'] = status
            else:
                result['status'] = [status] if status else []
        
        # Organization
        org_fields = ['org', 'organization']
        for field in org_fields:
            if hasattr(whois_obj, field):
                org_value = getattr(whois_obj, field)
                if org_value:
                    result['organization'] = org_value
                    break
        
        # Country
        if hasattr(whois_obj, 'country'):
            result['country'] = whois_obj.country
        
        # DNSSEC
        if hasattr(whois_obj, 'dnssec'):
            result['dnssec'] = whois_obj.dnssec
        
        # Raw text (first 2000 chars to avoid huge output)
        if hasattr(whois_obj, 'text'):
            result['raw_text'] = whois_obj.text[:2000] if whois_obj.text else None
        
        return result
    
    def _extract_emails(self, whois_data):
        """Extract email addresses from WHOIS data"""
        emails = set()
        
        # Check for direct email fields
        email_fields = ['emails', 'admin_email', 'tech_email', 'registrant_email']
        
        for field in email_fields:
            if field in whois_data:
                email_value = whois_data[field]
                if isinstance(email_value, list):
                    emails.update(email_value)
                elif isinstance(email_value, str) and email_value:
                    emails.add(email_value)
        
        # Extract from raw text using regex
        if 'raw_text' in whois_data and whois_data['raw_text']:
            email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
            found_emails = re.findall(email_pattern, whois_data['raw_text'])
            emails.update(found_emails)
        
        # Filter out privacy protection emails and invalid ones
        filtered_emails = set()
        privacy_domains = [
            'whoisguard.com', 'privateemail.com', 'domainsbyproxy.com',
            'privacyguardian.org', 'perfectprivacy.com', 'whoisprotection.cc'
        ]
        
        for email in emails:
            if email and '@' in email:
                domain_part = email.split('@')[1].lower()
                if not any(privacy_domain in domain_part for privacy_domain in privacy_domains):
                    # Basic email validation
                    if re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', email):
                        filtered_emails.add(email.lower())
        
        return list(filtered_emails)
    
    def _calculate_domain_age(self, creation_date):
        """Calculate domain age in days"""
        if not creation_date:
            return None
        
        try:
            import datetime
            if isinstance(creation_date, str):
                # Try to parse string date
                creation_date = datetime.datetime.strptime(creation_date, '%Y-%m-%d')
            
            age = datetime.datetime.now() - creation_date
            return age.days
            
        except Exception:
            return None