#!/usr/bin/env python3
"""
Social Media Analyzer

Analyzes social media presence and integration:
- Social media account discovery
- Social media integration analysis
- Brand presence assessment
- Contact information analysis
"""

import re
from urllib.parse import urlparse


class SocialAnalyzer:
    """Analyzer for social media presence and integration"""
    
    def __init__(self, config, logger):
        self.config = config
        self.logger = logger
        
        # Social media platforms and their patterns
        self.social_platforms = {
            'Facebook': {
                'domains': ['facebook.com', 'fb.com'],
                'patterns': [r'facebook\.com/[^"\s<>]+', r'fb\.com/[^"\s<>]+'],
                'api_patterns': [r'fb-root', r'facebook.*sdk']
            },
            'Twitter': {
                'domains': ['twitter.com', 'x.com'],
                'patterns': [r'twitter\.com/[^"\s<>]+', r'x\.com/[^"\s<>]+'],
                'api_patterns': [r'twitter.*widget', r'platform\.twitter\.com']
            },
            'LinkedIn': {
                'domains': ['linkedin.com'],
                'patterns': [r'linkedin\.com/[^"\s<>]+'],
                'api_patterns': [r'platform\.linkedin\.com']
            },
            'Instagram': {
                'domains': ['instagram.com'],
                'patterns': [r'instagram\.com/[^"\s<>]+'],
                'api_patterns': [r'instagram.*embed']
            },
            'YouTube': {
                'domains': ['youtube.com', 'youtu.be'],
                'patterns': [r'youtube\.com/[^"\s<>]+', r'youtu\.be/[^"\s<>]+'],
                'api_patterns': [r'youtube.*api', r'ytimg\.com']
            },
            'GitHub': {
                'domains': ['github.com'],
                'patterns': [r'github\.com/[^"\s<>]+'],
                'api_patterns': [r'github.*api']
            },
            'TikTok': {
                'domains': ['tiktok.com'],
                'patterns': [r'tiktok\.com/[^"\s<>]+'],
                'api_patterns': [r'tiktok.*embed']
            },
            'Pinterest': {
                'domains': ['pinterest.com'],
                'patterns': [r'pinterest\.com/[^"\s<>]+'],
                'api_patterns': [r'pinterest\.com/js']
            }
        }
    
    def analyze(self, results, discovered_data):
        """Perform comprehensive social media analysis"""
        analysis = {
            "social_presence": {},
            "social_integration": {},
            "contact_analysis": {},
            "brand_analysis": {},
            "recommendations": []
        }
        
        # Analyze social media presence
        analysis["social_presence"] = self._analyze_social_presence(results)
        
        # Analyze social media integration on website
        analysis["social_integration"] = self._analyze_social_integration(results)
        
        # Analyze contact information
        analysis["contact_analysis"] = self._analyze_contact_info(discovered_data)
        
        # Analyze brand presence
        analysis["brand_analysis"] = self._analyze_brand_presence(results, discovered_data)
        
        # Generate recommendations
        analysis["recommendations"] = self._generate_recommendations(analysis)
        
        return analysis
    
    def _analyze_social_presence(self, results):
        """Analyze discovered social media accounts"""
        presence_analysis = {
            "discovered_accounts": {},
            "platform_coverage": 0,
            "verification_status": {},
            "activity_indicators": {}
        }
        
        # Check HTTP data for social media links
        http_data = results.get("http", {})
        if isinstance(http_data, dict):
            data = http_data.get("data", {})
            if isinstance(data, dict):
                # Analyze content for social media links
                url_analysis = data.get("url_analysis", {})
                for url, url_info in url_analysis.items():
                    if isinstance(url_info, dict) and "html_snippet" in url_info:
                        html_content = url_info["html_snippet"]
                        if html_content:
                            self._extract_social_links(html_content, presence_analysis)
        
        # Check technology detection for social plugins
        tech_data = results.get("tech", {})
        if isinstance(tech_data, dict):
            data = tech_data.get("data", {})
            if isinstance(data, dict):
                content_analysis = data.get("content_analysis", {})
                
                social_plugins = content_analysis.get("social_plugins", {})
                if isinstance(social_plugins, dict):
                    for platform, links in social_plugins.items():
                        if links and platform not in presence_analysis["discovered_accounts"]:
                            presence_analysis["discovered_accounts"][platform] = links
        
        # Calculate platform coverage
        total_platforms = len(self.social_platforms)
        discovered_platforms = len(presence_analysis["discovered_accounts"])
        presence_analysis["platform_coverage"] = round((discovered_platforms / total_platforms) * 100, 1)
        
        return presence_analysis
    
    def _analyze_social_integration(self, results):
        """Analyze how social media is integrated into the website"""
        integration_analysis = {
            "integration_methods": [],
            "social_widgets": [],
            "social_apis": [],
            "sharing_capabilities": [],
            "integration_score": 0
        }
        
        # Check technology detection for social APIs and widgets
        tech_data = results.get("tech", {})
        if isinstance(tech_data, dict):
            data = tech_data.get("data", {})
            if isinstance(data, dict):
                # Check JavaScript frameworks for social integration
                js_frameworks = data.get("javascript_frameworks", [])
                if isinstance(js_frameworks, list):
                    for framework in js_frameworks:
                        for platform, platform_data in self.social_platforms.items():
                            for pattern in platform_data.get("api_patterns", []):
                                if re.search(pattern, framework, re.IGNORECASE):
                                    integration_analysis["social_apis"].append({
                                        "platform": platform,
                                        "integration": framework
                                    })
                                    integration_analysis["integration_score"] += 10
        
        # Check HTTP content for social widgets and sharing buttons
        http_data = results.get("http", {})
        if isinstance(http_data, dict):
            data = http_data.get("data", {})
            if isinstance(data, dict):
                url_analysis = data.get("url_analysis", {})
                
                for url, url_info in url_analysis.items():
                    if isinstance(url_info, dict) and "html_snippet" in url_info:
                        html_content = url_info["html_snippet"]
                        if html_content:
                            self._detect_social_widgets(html_content, integration_analysis)
        
        # Determine integration methods
        if integration_analysis["social_apis"]:
            integration_analysis["integration_methods"].append("API Integration")
        if integration_analysis["social_widgets"]:
            integration_analysis["integration_methods"].append("Social Widgets")
        if integration_analysis["sharing_capabilities"]:
            integration_analysis["integration_methods"].append("Sharing Buttons")
        
        return integration_analysis
    
    def _analyze_contact_info(self, discovered_data):
        """Analyze discovered contact information"""
        contact_analysis = {
            "email_analysis": {},
            "contact_methods": [],
            "professional_presence": [],
            "privacy_assessment": {}
        }
        
        emails = discovered_data.get("emails", set())
        
        if emails:
            email_domains = {}
            personal_emails = []
            business_emails = []
            
            for email in emails:
                if '@' in email:
                    domain = email.split('@')[1].lower()
                    email_domains[domain] = email_domains.get(domain, 0) + 1
                    
                    # Categorize emails
                    if self._is_personal_email(domain):
                        personal_emails.append(email)
                    else:
                        business_emails.append(email)
            
            contact_analysis["email_analysis"] = {
                "total_emails": len(emails),
                "unique_domains": len(email_domains),
                "domain_distribution": email_domains,
                "personal_emails": len(personal_emails),
                "business_emails": len(business_emails)
            }
            
            contact_analysis["contact_methods"].append("Email")
            
            # Privacy assessment
            if personal_emails:
                contact_analysis["privacy_assessment"]["personal_emails_exposed"] = len(personal_emails)
            
            if len(emails) > 5:
                contact_analysis["privacy_assessment"]["high_email_exposure"] = True
        
        return contact_analysis
    
    def _analyze_brand_presence(self, results, discovered_data):
        """Analyze overall brand presence and consistency"""
        brand_analysis = {
            "domain_variants": [],
            "brand_consistency": {},
            "online_footprint": {},
            "reputation_indicators": []
        }
        
        # Analyze subdomain patterns for brand variants
        subdomains = discovered_data.get("subdomains", set())
        brand_related_subdomains = []
        
        for subdomain in subdomains:
            # Look for brand-related subdomains
            subdomain_parts = subdomain.split('.')[0]
            if any(keyword in subdomain_parts.lower() for keyword in 
                   ['blog', 'shop', 'store', 'news', 'support', 'help', 'api', 'developer']):
                brand_related_subdomains.append(subdomain)
        
        brand_analysis["domain_variants"] = brand_related_subdomains
        
        # Analyze technology consistency
        tech_data = results.get("tech", {})
        if isinstance(tech_data, dict):
            data = tech_data.get("data", {})
            if isinstance(data, dict):
                summary = data.get("summary", {})
                
                # Check for consistent branding technologies
                cms = summary.get("cms", [])
                if cms:
                    brand_analysis["brand_consistency"]["cms_platform"] = cms[0]
                
                analytics = summary.get("analytics", [])
                if analytics:
                    brand_analysis["brand_consistency"]["analytics_platform"] = analytics
        
        # Online footprint assessment
        total_subdomains = len(subdomains)
        total_emails = len(discovered_data.get("emails", set()))
        
        if total_subdomains > 10:
            brand_analysis["online_footprint"]["size"] = "Large"
        elif total_subdomains > 5:
            brand_analysis["online_footprint"]["size"] = "Medium"
        else:
            brand_analysis["online_footprint"]["size"] = "Small"
        
        brand_analysis["online_footprint"]["metrics"] = {
            "subdomains": total_subdomains,
            "email_addresses": total_emails,
            "ip_addresses": len(discovered_data.get("ip_addresses", set()))
        }
        
        return brand_analysis
    
    def _extract_social_links(self, html_content, presence_analysis):
        """Extract social media links from HTML content"""
        for platform, platform_data in self.social_platforms.items():
            for pattern in platform_data["patterns"]:
                matches = re.findall(pattern, html_content, re.IGNORECASE)
                if matches:
                    if platform not in presence_analysis["discovered_accounts"]:
                        presence_analysis["discovered_accounts"][platform] = []
                    
                    for match in matches:
                        # Clean up the URL
                        if not match.startswith('http'):
                            match = 'https://' + match
                        
                        if match not in presence_analysis["discovered_accounts"][platform]:
                            presence_analysis["discovered_accounts"][platform].append(match)
    
    def _detect_social_widgets(self, html_content, integration_analysis):
        """Detect social media widgets and sharing buttons"""
        # Common social widget patterns
        widget_patterns = {
            "Facebook Like Button": r'fb-like|facebook.*like',
            "Twitter Follow Button": r'twitter-follow|twitter.*follow',
            "LinkedIn Share": r'linkedin.*share',
            "Pinterest Save": r'pinterest.*save',
            "Social Share Buttons": r'social.*share|share.*button',
            "Facebook Comments": r'fb-comments|facebook.*comment',
            "Twitter Timeline": r'twitter-timeline',
            "Instagram Feed": r'instagram.*feed'
        }
        
        for widget_name, pattern in widget_patterns.items():
            if re.search(pattern, html_content, re.IGNORECASE):
                integration_analysis["social_widgets"].append(widget_name)
                integration_analysis["integration_score"] += 5
        
        # Detect sharing capabilities
        sharing_patterns = [
            r'share.*facebook', r'share.*twitter', r'share.*linkedin',
            r'addthis', r'sharethis', r'social.*sharing'
        ]
        
        for pattern in sharing_patterns:
            if re.search(pattern, html_content, re.IGNORECASE):
                integration_analysis["sharing_capabilities"].append("Social Sharing Detected")
                integration_analysis["integration_score"] += 10
                break
    
    def _is_personal_email(self, domain):
        """Check if email domain is a personal email provider"""
        personal_domains = [
            'gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com',
            'icloud.com', 'aol.com', 'protonmail.com', 'mail.com',
            'yandex.com', 'zoho.com', 'fastmail.com'
        ]
        return domain in personal_domains
    
    def _generate_recommendations(self, analysis):
        """Generate recommendations based on social media analysis"""
        recommendations = []
        
        social_presence = analysis.get("social_presence", {})
        social_integration = analysis.get("social_integration", {})
        contact_analysis = analysis.get("contact_analysis", {})
        
        # Social presence recommendations
        platform_coverage = social_presence.get("platform_coverage", 0)
        if platform_coverage < 30:
            recommendations.append("Consider establishing presence on major social media platforms")
        
        discovered_accounts = social_presence.get("discovered_accounts", {})
        if not discovered_accounts:
            recommendations.append("No social media accounts found - consider adding social media links to website")
        
        # Social integration recommendations
        integration_score = social_integration.get("integration_score", 0)
        if integration_score < 20:
            recommendations.append("Improve social media integration with sharing buttons and social widgets")
        
        # Contact information recommendations
        email_analysis = contact_analysis.get("email_analysis", {})
        privacy_assessment = contact_analysis.get("privacy_assessment", {})
        
        if privacy_assessment.get("personal_emails_exposed"):
            recommendations.append("Consider using business email addresses instead of personal ones")
        
        if privacy_assessment.get("high_email_exposure"):
            recommendations.append("Review email address exposure for privacy considerations")
        
        # General recommendations
        if len(discovered_accounts) > 0 and integration_score == 0:
            recommendations.append("Social media accounts found but no website integration detected")
        
        return recommendations