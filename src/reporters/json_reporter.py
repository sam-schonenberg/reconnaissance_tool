#!/usr/bin/env python3
"""
JSON Report Generator

Generates machine-readable JSON reports for programmatic processing.
"""

import json
import datetime
from .base_reporter import BaseReporter


class JsonReporter(BaseReporter):
    """Generator for JSON reports"""
    
    def generate_report(self, report_data):
        """Generate comprehensive JSON report"""
        # Main comprehensive JSON report
        self._generate_comprehensive_json(report_data)
        
        # Summary JSON report
        self._generate_summary_json(report_data)
        
        # Individual component JSON files
        self._generate_component_json_files(report_data)
        
        self.logger.info("JSON reports generated")
    
    def _generate_comprehensive_json(self, report_data):
        """Generate comprehensive JSON report with all data"""
        json_path = self.output_dir / "comprehensive_data.json"
        
        # Prepare comprehensive report data
        comprehensive_data = {
            "metadata": {
                "target_domain": report_data['domain'],
                "scan_timestamp": report_data['timestamp'],
                "generated_at": datetime.datetime.utcnow().isoformat() + "Z",
                "report_version": "1.0",
                "tool_name": "Passive Reconnaissance Tool"
            },
            "summary": {
                "subdomains_found": len(report_data.get('subdomains', [])),
                "emails_found": len(report_data.get('emails', [])),
                "ip_addresses_found": len(report_data.get('ip_addresses', [])),
                "total_data_points": self._count_total_data_points(report_data)
            },
            "discovered_assets": {
                "subdomains": sorted(list(report_data.get('subdomains', []))),
                "email_addresses": sorted(list(report_data.get('emails', []))),
                "ip_addresses": sorted(list(report_data.get('ip_addresses', [])))
            },
            "reconnaissance_results": self._clean_results_for_json(report_data.get('results', {})),
            "analysis": self._extract_analysis_data(report_data)
        }
        
        # Write JSON with proper formatting
        with open(json_path, 'w', encoding='utf-8') as f:
            json.dump(comprehensive_data, f, indent=2, default=self._json_serializer, ensure_ascii=False)
    
    def _generate_summary_json(self, report_data):
        """Generate summary JSON report with key findings"""
        json_path = self.output_dir / "summary.json"
        
        summary_data = {
            "scan_info": {
                "target": report_data['domain'],
                "timestamp": report_data['timestamp'],
                "generated_at": datetime.datetime.utcnow().isoformat() + "Z"
            },
            "key_findings": {
                "subdomains": {
                    "total": len(report_data.get('subdomains', [])),
                    "notable": self._get_notable_subdomains(report_data.get('subdomains', []))
                },
                "emails": {
                    "total": len(report_data.get('emails', [])),
                    "domains": self._analyze_email_domains(report_data.get('emails', []))
                },
                "security": self._get_security_summary(report_data),
                "technology": self._get_technology_summary(report_data)
            },
            "data_collection_status": self._get_collection_status(report_data.get('results', {})),
            "recommendations": self._compile_recommendations(report_data)
        }
        
        with open(json_path, 'w', encoding='utf-8') as f:
            json.dump(summary_data, f, indent=2, default=self._json_serializer, ensure_ascii=False)
    
    def _generate_component_json_files(self, report_data):
        """Generate individual JSON files for each component"""
        results = report_data.get('results', {})
        
        # Generate individual component files
        components = ['whois', 'dns', 'cert', 'http', 'tech', 'subdomain', 'port', 'api']
        
        for component in components:
            if component in results:
                component_path = self.output_dir / f"{component}_data.json"
                component_data = {
                    "component": component,
                    "target": report_data['domain'],
                    "timestamp": report_data['timestamp'],
                    "data": self._clean_results_for_json(results[component])
                }
                
                with open(component_path, 'w', encoding='utf-8') as f:
                    json.dump(component_data, f, indent=2, default=self._json_serializer, ensure_ascii=False)
    
    def _clean_results_for_json(self, data):
        """Clean and prepare data for JSON serialization"""
        if isinstance(data, dict):
            cleaned = {}
            for key, value in data.items():
                cleaned[key] = self._clean_results_for_json(value)
            return cleaned
        elif isinstance(data, list):
            return [self._clean_results_for_json(item) for item in data]
        elif isinstance(data, set):
            return sorted(list(data))
        else:
            return data
    
    def _json_serializer(self, obj):
        """Custom JSON serializer for datetime and other objects"""
        if isinstance(obj, datetime.datetime):
            return obj.isoformat() + "Z"
        elif isinstance(obj, datetime.date):
            return obj.isoformat()
        elif isinstance(obj, set):
            return sorted(list(obj))
        elif hasattr(obj, '__dict__'):
            return obj.__dict__
        else:
            return str(obj)
    
    def _count_total_data_points(self, report_data):
        """Count total data points collected"""
        total = 0
        total += len(report_data.get('subdomains', []))
        total += len(report_data.get('emails', []))
        total += len(report_data.get('ip_addresses', []))
        
        # Count data points from results
        results = report_data.get('results', {})
        for component, data in results.items():
            if isinstance(data, dict) and 'data' in data:
                total += self._count_dict_entries(data['data'])
        
        return total
    
    def _count_dict_entries(self, data):
        """Recursively count entries in nested dictionaries"""
        if isinstance(data, dict):
            return sum(self._count_dict_entries(value) for value in data.values())
        elif isinstance(data, list):
            return len(data)
        else:
            return 1 if data else 0
    
    def _get_notable_subdomains(self, subdomains):
        """Extract notable subdomains for summary"""
        notable = []
        keywords = ['api', 'admin', 'dev', 'test', 'staging', 'mail', 'ftp', 'vpn']
        
        for subdomain in subdomains:
            subdomain_lower = subdomain.lower()
            for keyword in keywords:
                if keyword in subdomain_lower:
                    notable.append(subdomain)
                    break
        
        return notable[:10]  # Limit to top 10
    
    def _analyze_email_domains(self, emails):
        """Analyze email domains for summary"""
        domain_counts = {}
        
        for email in emails:
            if '@' in email:
                domain = email.split('@')[1].lower()
                domain_counts[domain] = domain_counts.get(domain, 0) + 1
        
        return {
            "unique_domains": len(domain_counts),
            "domain_distribution": dict(sorted(domain_counts.items(), key=lambda x: x[1], reverse=True)[:5])
        }
    
    def _get_security_summary(self, report_data):
        """Extract security summary"""
        security_data = self.safe_get_data(report_data, 'results', 'analysis', 'security', default={})
        
        return {
            "overall_score": security_data.get('overall_score'),
            "security_grade": security_data.get('security_grade'),
            "critical_issues": len([issue for issue in security_data.get('security_issues', []) if 'critical' in issue.lower()]),
            "total_issues": len(security_data.get('security_issues', [])),
            "total_warnings": len(security_data.get('warnings', []))
        }
    
    def _get_technology_summary(self, report_data):
        """Extract technology summary"""
        tech_data = self.safe_get_data(report_data, 'results', 'tech', 'data', 'summary', default={})
        
        summary = {}
        for category, tech_list in tech_data.items():
            if isinstance(tech_list, list) and tech_list:
                summary[category] = len(tech_list)
        
        return summary
    
    def _get_collection_status(self, results):
        """Get data collection status for each component"""
        status = {}
        
        for component, data in results.items():
            if isinstance(data, dict):
                if 'error' in data:
                    status[component] = "failed"
                else:
                    status[component] = "success"
            else:
                status[component] = "unknown"
        
        return status
    
    def _compile_recommendations(self, report_data):
        """Compile recommendations from all analyses"""
        recommendations = []
        
        # Security recommendations
        security_data = self.safe_get_data(report_data, 'results', 'analysis', 'security', default={})
        recommendations.extend(security_data.get('recommendations', []))
        
        # Content analysis recommendations
        content_data = self.safe_get_data(report_data, 'results', 'analysis', 'content', default={})
        seo_analysis = content_data.get('seo_analysis', {})
        recommendations.extend(seo_analysis.get('recommendations', []))
        
        # Social media recommendations
        social_data = self.safe_get_data(report_data, 'results', 'analysis', 'social', default={})
        recommendations.extend(social_data.get('recommendations', []))
        
        # Remove duplicates and return
        return list(set(recommendations))
    
    def _extract_analysis_data(self, report_data):
        """Extract all analysis data"""
        analysis_data = {}
        
        results = report_data.get('results', {})
        if 'analysis' in results:
            analysis_results = results['analysis']
            
            # Security analysis
            if 'security' in analysis_results:
                analysis_data['security'] = self._clean_results_for_json(analysis_results['security'])
            
            # Content analysis
            if 'content' in analysis_results:
                analysis_data['content'] = self._clean_results_for_json(analysis_results['content'])
            
            # Social analysis
            if 'social' in analysis_results:
                analysis_data['social'] = self._clean_results_for_json(analysis_results['social'])
        
        return analysis_data