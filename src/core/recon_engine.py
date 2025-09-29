#!/usr/bin/env python3
"""
Reconnaissance Engine - Main orchestrator for passive reconnaissance

This module coordinates all reconnaissance activities and manages the data flow
between collectors, analyzers, and reporters.
"""

import datetime
import os
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

from collectors.whois_collector import WhoisCollector
from collectors.dns_collector import DnsCollector
from collectors.cert_collector import CertCollector
from collectors.http_collector import HttpCollector
from collectors.subdomain_collector import SubdomainCollector
from collectors.tech_collector import TechCollector
from collectors.port_collector import PortCollector
from collectors.api_collector import ApiCollector

from analyzers.security_analyzer import SecurityAnalyzer
from analyzers.content_analyzer import ContentAnalyzer
from analyzers.social_analyzer import SocialAnalyzer

from reporters.text_reporter import TextReporter
from reporters.csv_reporter import CsvReporter
from reporters.json_reporter import JsonReporter

from utils.logger import setup_logger
from utils.file_handler import create_output_directory
from utils.search_history import get_default_history_manager


class ReconEngine:
    """Main reconnaissance engine that orchestrates all data collection and analysis"""
    
    def __init__(self, domain, config):
        self.domain = domain.lower().strip()
        self.config = config
        self.timestamp = datetime.datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        self.start_time = None
        
        # Setup logging
        self.logger = setup_logger(verbose=config.get('VERBOSE', False))
        
        # Create output directory
        self.output_dir = create_output_directory(self.domain, self.timestamp)
        self.raw_dir = self.output_dir / "raw_responses"
        self.raw_dir.mkdir(exist_ok=True)
        
        # Initialize data storage
        self.results = {}
        self.subdomains = set()
        self.emails = set()
        self.ip_addresses = set()
        
        # Initialize components
        self._init_collectors()
        self._init_analyzers()
        self._init_reporters()
        
        # Initialize search history manager
        self.search_history = get_default_history_manager()
        
        # Track scan configuration for history
        self.scan_config = {
            'collectors_used': [],
            'analyzers_used': [],
            'output_formats': ['text', 'csv', 'json'],  # Default formats
            'quick_scan': config.get('QUICK_SCAN', False),
            'skip_apis': config.get('SKIP_APIS', False),
            'verbose': config.get('VERBOSE', False)
        }
    
    def _init_collectors(self):
        """Initialize all data collectors"""
        self.collectors = {
            'whois': WhoisCollector(self.domain, self.config, self.logger),
            'dns': DnsCollector(self.domain, self.config, self.logger),
            'cert': CertCollector(self.domain, self.config, self.logger),
            'http': HttpCollector(self.domain, self.config, self.logger),
            'subdomain': SubdomainCollector(self.domain, self.config, self.logger),
            'tech': TechCollector(self.domain, self.config, self.logger),
            'port': PortCollector(self.domain, self.config, self.logger),
            'api': ApiCollector(self.domain, self.config, self.logger)
        }
    
    def _init_analyzers(self):
        """Initialize all analyzers"""
        self.analyzers = {
            'security': SecurityAnalyzer(self.config, self.logger),
            'content': ContentAnalyzer(self.config, self.logger),
            'social': SocialAnalyzer(self.config, self.logger)
        }
    
    def _init_reporters(self):
        """Initialize all reporters"""
        self.reporters = {
            'text': TextReporter(self.output_dir, self.logger),
            'csv': CsvReporter(self.output_dir, self.logger),
            'json': JsonReporter(self.output_dir, self.logger)
        }
    
    def run_reconnaissance(self):
        """Run the complete reconnaissance workflow"""
        self.start_time = datetime.datetime.utcnow()
        
        self.log(f"Starting comprehensive passive reconnaissance for {self.domain}")
        self.log(f"Output directory: {self.output_dir}")
        
        try:
            # Phase 1: Basic data collection
            self._phase_basic_collection()
            
            # Phase 2: Advanced data collection (depends on Phase 1 results)
            self._phase_advanced_collection()
            
            # Phase 3: Analysis
            self._phase_analysis()
            
            # Phase 4: Report generation
            self._phase_reporting()
            
            # Phase 5: Update search history
            self._update_search_history("completed")
            
            # Display summary
            self.display_summary()
            
            return self.results
            
        except Exception as e:
            self.logger.error(f"Reconnaissance failed: {e}")
            # Still update history with error status
            self._update_search_history("failed", str(e))
            raise
    
    def _phase_basic_collection(self):
        """Phase 1: Basic reconnaissance data collection"""
        self.logger.info("Phase 1: Basic data collection")
        
        # Core collectors that don't depend on other data
        basic_collectors = ['whois', 'dns', 'cert', 'http']
        
        for collector_name in basic_collectors:
            if self._should_run_collector(collector_name):
                try:
                    self.logger.info(f"Running {collector_name} collector...")
                    collector = self.collectors[collector_name]
                    result = collector.collect()
                    self.results[collector_name] = result
                    
                    # Save raw response
                    self._save_raw_response(f"{collector_name}.json", result)
                    
                    # Extract common data for other collectors
                    self._extract_common_data(collector_name, result)
                    
                    # Track which collectors were used
                    if collector_name not in self.scan_config['collectors_used']:
                        self.scan_config['collectors_used'].append(collector_name)
                    
                except Exception as e:
                    self.logger.error(f"Error in {collector_name} collector: {e}")
                    self.results[collector_name] = {"error": str(e)}
    
    def _phase_advanced_collection(self):
        """Phase 2: Advanced data collection using basic results"""
        self.logger.info("Phase 2: Advanced data collection")
        
        # Update collectors with discovered data
        self._update_collector_data()
        
        # Advanced collectors that depend on basic results
        advanced_collectors = ['subdomain', 'tech', 'port']
        
        # Skip API collector if requested
        if not self.config.get('SKIP_APIS', False):
            advanced_collectors.append('api')
        
        for collector_name in advanced_collectors:
            if self._should_run_collector(collector_name):
                try:
                    self.logger.info(f"Running {collector_name} collector...")
                    collector = self.collectors[collector_name]
                    result = collector.collect()
                    self.results[collector_name] = result
                    
                    # Save raw response
                    self._save_raw_response(f"{collector_name}.json", result)
                    
                    # Extract additional data
                    self._extract_common_data(collector_name, result)
                    
                    # Track which collectors were used
                    if collector_name not in self.scan_config['collectors_used']:
                        self.scan_config['collectors_used'].append(collector_name)
                    
                except Exception as e:
                    self.logger.error(f"Error in {collector_name} collector: {e}")
                    self.results[collector_name] = {"error": str(e)}
    
    def _phase_analysis(self):
        """Phase 3: Analyze collected data"""
        self.logger.info("Phase 3: Data analysis")
        
        analysis_results = {}
        
        for analyzer_name, analyzer in self.analyzers.items():
            if self._should_run_analyzer(analyzer_name):
                try:
                    self.logger.info(f"Running {analyzer_name} analysis...")
                    result = analyzer.analyze(self.results, {
                        'subdomains': self.subdomains,
                        'emails': self.emails,
                        'ip_addresses': self.ip_addresses
                    })
                    analysis_results[analyzer_name] = result
                    
                    # Track which analyzers were used
                    if analyzer_name not in self.scan_config['analyzers_used']:
                        self.scan_config['analyzers_used'].append(analyzer_name)
                    
                except Exception as e:
                    self.logger.error(f"Error in {analyzer_name} analysis: {e}")
                    analysis_results[analyzer_name] = {"error": str(e)}
        
        self.results['analysis'] = analysis_results
    
    def _phase_reporting(self):
        """Phase 4: Generate reports"""
        self.logger.info("Phase 4: Report generation")
        
        report_data = {
            'domain': self.domain,
            'timestamp': self.timestamp,
            'results': self.results,
            'subdomains': sorted(list(self.subdomains)),
            'emails': sorted(list(self.emails)),
            'ip_addresses': sorted(list(self.ip_addresses))
        }
        
        for reporter_name, reporter in self.reporters.items():
            if self._should_generate_report(reporter_name):
                try:
                    self.logger.info(f"Generating {reporter_name} report...")
                    reporter.generate_report(report_data)
                    
                except Exception as e:
                    self.logger.error(f"Error generating {reporter_name} report: {e}")
    
    def _should_run_collector(self, collector_name):
        """Check if a collector should be run based on configuration"""
        # Check if collector is enabled (could be extended for GUI selection)
        enabled_collectors = self.config.get('enabled_collectors', None)
        if enabled_collectors is not None:
            return collector_name in enabled_collectors
        
        # Default: run all collectors except port (which is slower)
        if collector_name == 'port':
            return not self.config.get('QUICK_SCAN', False)
        
        return True
    
    def _should_run_analyzer(self, analyzer_name):
        """Check if an analyzer should be run based on configuration"""
        enabled_analyzers = self.config.get('enabled_analyzers', None)
        if enabled_analyzers is not None:
            return analyzer_name in enabled_analyzers
        
        # Default: run all analyzers
        return True
    
    def _should_generate_report(self, reporter_name):
        """Check if a report should be generated based on configuration"""
        enabled_formats = self.config.get('enabled_formats', None)
        if enabled_formats is not None:
            return reporter_name in enabled_formats
        
        # Default: generate all reports
        return True
    
    def _update_collector_data(self):
        """Update collectors with data discovered in basic phase"""
        common_data = {
            'subdomains': self.subdomains,
            'emails': self.emails,
            'ip_addresses': self.ip_addresses
        }
        
        for collector in self.collectors.values():
            if hasattr(collector, 'update_discovered_data'):
                collector.update_discovered_data(common_data)
    
    def _extract_common_data(self, collector_name, result):
        """Extract common data from collector results"""
        if not isinstance(result, dict) or 'error' in result:
            return
        
        # Navigate to the actual data
        data = result.get('data', result)
        if not isinstance(data, dict):
            return
        
        # Extract subdomains
        if 'subdomains' in data:
            subdomains = data['subdomains']
            if isinstance(subdomains, (list, set)):
                self.subdomains.update(subdomains)
        
        # Extract emails
        if 'emails' in data:
            emails = data['emails']
            if isinstance(emails, (list, set)):
                self.emails.update(emails)
        
        # Extract IP addresses
        if 'ip_addresses' in data:
            ip_addresses = data['ip_addresses']
            if isinstance(ip_addresses, (list, set)):
                self.ip_addresses.update(ip_addresses)
        
        # Extract from DNS records
        if collector_name == 'dns' and 'records' in data:
            dns_records = data['records']
            if isinstance(dns_records, dict):
                # A records
                if 'A' in dns_records and isinstance(dns_records['A'], list):
                    self.ip_addresses.update(dns_records['A'])
                # AAAA records
                if 'AAAA' in dns_records and isinstance(dns_records['AAAA'], list):
                    self.ip_addresses.update(dns_records['AAAA'])
        
        # Extract from certificate SANs
        if collector_name == 'cert' and 'certificates' in data:
            certificates = data['certificates']
            if isinstance(certificates, dict):
                for cert_info in certificates.values():
                    if isinstance(cert_info, dict) and 'subject_alt_names' in cert_info:
                        sans = cert_info['subject_alt_names']
                        if isinstance(sans, list):
                            for san in sans:
                                if san.endswith(f".{self.domain}") or san == self.domain:
                                    self.subdomains.add(san)
        
        # Extract from subdomain discovery results
        if collector_name == 'subdomain' and 'subdomains' in data:
            subdomains = data['subdomains']
            if isinstance(subdomains, list):
                self.subdomains.update(subdomains)
    
    def _save_raw_response(self, filename, data):
        """Save raw responses for debugging"""
        try:
            filepath = self.raw_dir / filename
            
            if isinstance(data, (dict, list)):
                import json
                with open(filepath, 'w', encoding='utf-8') as f:
                    json.dump(data, f, indent=2, default=str)
            else:
                with open(filepath, 'w', encoding='utf-8') as f:
                    f.write(str(data))
                    
        except Exception as e:
            self.logger.warning(f"Failed to save raw response {filename}: {e}")
    
    def _update_search_history(self, status="completed", error_message=None):
        """Update search history with scan results"""
        try:
            # Calculate duration
            duration = 0
            if self.start_time:
                end_time = datetime.datetime.utcnow()
                duration = (end_time - self.start_time).total_seconds()
            
            # Get security analysis results
            security_score = None
            security_grade = None
            if 'analysis' in self.results and 'security' in self.results['analysis']:
                security_analysis = self.results['analysis']['security']
                security_score = security_analysis.get('overall_score')
                security_grade = security_analysis.get('security_grade')
            
            # Count technologies detected
            technologies_detected = 0
            if 'tech' in self.results and isinstance(self.results['tech'], dict):
                tech_data = self.results['tech'].get('data', {})
                summary = tech_data.get('summary', {})
                for category, tech_list in summary.items():
                    if isinstance(tech_list, list):
                        technologies_detected += len(tech_list)
            
            # Count open ports
            ports_found = 0
            if 'port' in self.results and isinstance(self.results['port'], dict):
                port_data = self.results['port'].get('data', {})
                open_ports = port_data.get('open_ports', {})
                for ip, ports in open_ports.items():
                    if isinstance(ports, list):
                        ports_found += len(ports)
            
            # Count API calls made
            api_calls_made = 0
            if 'api' in self.results and isinstance(self.results['api'], dict):
                api_data = self.results['api'].get('data', {})
                api_calls_made = len([k for k, v in api_data.items() 
                                    if isinstance(v, dict) and 'error' not in v])
            
            # Prepare results summary
            results_summary = {
                "subdomains_found": len(self.subdomains),
                "emails_found": len(self.emails),
                "ip_addresses_found": len(self.ip_addresses),
                "security_score": security_score,
                "security_grade": security_grade,
                "technologies_detected": technologies_detected,
                "ports_found": ports_found,
                "api_calls_made": api_calls_made,
                "reports_generated": self.scan_config['output_formats'],
                "duration_seconds": round(duration, 2),
                "status": status
            }
            
            if error_message:
                results_summary["error_message"] = error_message
            
            # Add to search history
            self.search_history.add_search(
                domain=self.domain,
                scan_config=self.scan_config,
                results_summary=results_summary,
                output_dir=str(self.output_dir)
            )
            
        except Exception as e:
            self.logger.warning(f"Failed to update search history: {e}")
    
    def display_summary(self):
        """Display reconnaissance summary"""
        print(f"\n{'='*60}")
        print("RECONNAISSANCE SUMMARY")
        print(f"{'='*60}")
        print(f"Domain: {self.domain}")
        print(f"Timestamp: {self.timestamp}")
        print(f"Output Directory: {self.output_dir}")
        print(f"{'='*60}")
        print(f"Subdomains Found: {len(self.subdomains)}")
        print(f"Email Addresses Found: {len(self.emails)}")
        print(f"IP Addresses Found: {len(self.ip_addresses)}")
        print(f"{'='*60}")
        
        # Show collector status
        print("Collector Status:")
        for name, result in self.results.items():
            if name == 'analysis':
                continue
            status = "✓ Success" if not isinstance(result, dict) or 'error' not in result else "✗ Failed"
            print(f"  {name.capitalize()}: {status}")
        
        print(f"{'='*60}")
        print(f"Reports generated in: {self.output_dir}")
        print(f"💾 Search saved to history")
        print(f"{'='*60}")
    
    def log(self, message):
        """Convenience method for logging"""
        self.logger.info(message)
    
    # Convenience methods for history access
    def get_search_history(self, limit=10):
        """Get recent search history"""
        return self.search_history.get_search_history(limit)
    
    def get_domain_history(self, domain):
        """Get search history for a specific domain"""
        return self.search_history.get_domain_history(domain)
    
    def get_recent_domains(self, limit=10):
        """Get recently searched domains"""
        return self.search_history.get_recent_domains(limit)
    
    def set_enabled_collectors(self, collectors):
        """Set which collectors should be enabled"""
        self.config['enabled_collectors'] = collectors
    
    def set_enabled_analyzers(self, analyzers):
        """Set which analyzers should be enabled"""
        self.config['enabled_analyzers'] = analyzers
    
    def set_enabled_formats(self, formats):
        """Set which report formats should be generated"""
        self.config['enabled_formats'] = formats
        self.scan_config['output_formats'] = formats