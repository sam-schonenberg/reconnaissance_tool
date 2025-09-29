#!/usr/bin/env python3
"""
Content Analyzer

Analyzes web content and metadata:
- Technology stack analysis
- SEO and metadata evaluation
- Content structure analysis
- Social media integration analysis
"""

import re
from collections import Counter


class ContentAnalyzer:
    """Analyzer for web content and metadata"""
    
    def __init__(self, config, logger):
        self.config = config
        self.logger = logger
    
    def analyze(self, results, discovered_data):
        """Perform comprehensive content analysis"""
        analysis = {
            "technology_summary": {},
            "seo_analysis": {},
            "content_structure": {},
            "social_integration": {},
            "metadata_analysis": {}
        }
        
        # Analyze technology stack
        analysis["technology_summary"] = self._analyze_technology_stack(results.get("tech", {}))
        
        # Analyze SEO and metadata
        analysis["seo_analysis"] = self._analyze_seo_metadata(results.get("http", {}))
        
        # Analyze content structure
        analysis["content_structure"] = self._analyze_content_structure(results.get("http", {}))
        
        # Analyze social media integration
        analysis["social_integration"] = self._analyze_social_integration(results)
        
        # Analyze discovered metadata
        analysis["metadata_analysis"] = self._analyze_metadata(results, discovered_data)
        
        return analysis
    
    def _analyze_technology_stack(self, tech_data):
        """Analyze and summarize technology stack"""
        tech_summary = {
            "total_technologies": 0,
            "categories": {},
            "popular_technologies": [],
            "framework_analysis": {},
            "security_implications": []
        }
        
        if not isinstance(tech_data, dict) or "error" in tech_data:
            tech_summary["error"] = "Technology data not available"
            return tech_summary
        
        # Get the data portion
        data = tech_data.get("data", {})
        if not isinstance(data, dict):
            tech_summary["error"] = "Invalid technology data format"
            return tech_summary
        
        # Process builtwith data
        builtwith_data = data.get("builtwith", {})
        if isinstance(builtwith_data, dict) and "error" not in builtwith_data:
            for category, technologies in builtwith_data.items():
                if isinstance(technologies, list) and technologies:
                    tech_summary["categories"][category] = len(technologies)
                    tech_summary["total_technologies"] += len(technologies)
        
        # Process consolidated summary
        summary = data.get("summary", {})
        if isinstance(summary, dict):
            for category, tech_list in summary.items():
                if isinstance(tech_list, list) and tech_list:
                    tech_summary["categories"][category] = len(tech_list)
                    
                    # Identify popular/notable technologies
                    for tech in tech_list:
                        if self._is_notable_technology(tech):
                            tech_summary["popular_technologies"].append(tech)
        
        # Framework analysis
        frameworks = summary.get("frameworks", []) if isinstance(summary, dict) else []
        js_libraries = summary.get("javascript_libraries", []) if isinstance(summary, dict) else []
        
        if frameworks or js_libraries:
            tech_summary["framework_analysis"] = {
                "backend_frameworks": [f for f in frameworks if self._is_backend_framework(f)],
                "frontend_frameworks": [f for f in frameworks if self._is_frontend_framework(f)],
                "javascript_libraries": js_libraries[:10],  # Limit to top 10
                "modern_stack": self._detect_modern_stack(frameworks + js_libraries)
            }
        
        # Security implications
        tech_summary["security_implications"] = self._analyze_tech_security(summary)
        
        return tech_summary
    
    def _analyze_seo_metadata(self, http_data):
        """Analyze SEO and metadata from HTTP responses"""
        seo_analysis = {
            "score": 0,
            "issues": [],
            "recommendations": [],
            "metadata_found": {},
            "seo_elements": {}
        }
        
        if not isinstance(http_data, dict) or "error" in http_data:
            seo_analysis["issues"].append("HTTP data not available for SEO analysis")
            return seo_analysis
        
        # Get the data portion
        data = http_data.get("data", {})
        if not isinstance(data, dict):
            seo_analysis["issues"].append("Invalid HTTP data format")
            return seo_analysis
        
        url_analysis = data.get("url_analysis", {})
        
        # Analyze each URL's content
        for url, url_info in url_analysis.items():
            if isinstance(url_info, dict) and "content_analysis" in url_info:
                content = url_info["content_analysis"]
                
                # Title analysis
                title = content.get("title", "")
                if title:
                    seo_analysis["seo_elements"]["title"] = title
                    seo_analysis["score"] += 20
                    
                    if len(title) < 30:
                        seo_analysis["issues"].append("Page title is too short")
                    elif len(title) > 60:
                        seo_analysis["issues"].append("Page title is too long")
                    else:
                        seo_analysis["score"] += 10
                else:
                    seo_analysis["issues"].append("No page title found")
                
                # Meta description analysis
                meta_desc = content.get("meta_description", "")
                if meta_desc:
                    seo_analysis["seo_elements"]["meta_description"] = meta_desc
                    seo_analysis["score"] += 20
                    
                    if len(meta_desc) < 120:
                        seo_analysis["issues"].append("Meta description is too short")
                    elif len(meta_desc) > 160:
                        seo_analysis["issues"].append("Meta description is too long")
                    else:
                        seo_analysis["score"] += 10
                else:
                    seo_analysis["issues"].append("No meta description found")
                
                # Meta keywords (less important now but still noted)
                meta_keywords = content.get("meta_keywords", "")
                if meta_keywords:
                    seo_analysis["metadata_found"]["keywords"] = meta_keywords
                
                # Language detection
                language = content.get("language", "")
                if language:
                    seo_analysis["metadata_found"]["language"] = language
                    seo_analysis["score"] += 5
                
                # Generator meta tag
                generator = content.get("generator", "")
                if generator:
                    seo_analysis["metadata_found"]["generator"] = generator
                
                # Charset
                charset = content.get("charset", "")
                if charset:
                    seo_analysis["metadata_found"]["charset"] = charset
                    if charset.lower() == "utf-8":
                        seo_analysis["score"] += 5
                
                break  # Analyze first successful URL only
        
        # Generate recommendations
        if seo_analysis["score"] < 50:
            seo_analysis["recommendations"].append("Improve basic SEO elements (title, meta description)")
        if not seo_analysis["seo_elements"].get("title"):
            seo_analysis["recommendations"].append("Add a descriptive page title")
        if not seo_analysis["seo_elements"].get("meta_description"):
            seo_analysis["recommendations"].append("Add a compelling meta description")
        
        return seo_analysis
    
    def _analyze_content_structure(self, http_data):
        """Analyze content structure and accessibility"""
        structure_analysis = {
            "accessibility_score": 0,
            "structure_issues": [],
            "content_metrics": {},
            "recommendations": []
        }
        
        if not isinstance(http_data, dict) or "error" in http_data:
            return structure_analysis
        
        # Get the data portion
        data = http_data.get("data", {})
        if not isinstance(data, dict):
            return structure_analysis
        
        # Analyze robots.txt and sitemap
        endpoint_discovery = data.get("endpoint_discovery", {})
        
        robots_info = endpoint_discovery.get("/robots.txt", {})
        if robots_info and robots_info.get("accessible", False):
            structure_analysis["content_metrics"]["robots_txt"] = "Present"
            structure_analysis["accessibility_score"] += 10
            
            # Analyze robots.txt content
            if "parsed_robots" in robots_info:
                parsed = robots_info["parsed_robots"]
                if isinstance(parsed, dict):
                    structure_analysis["content_metrics"]["robots_directives"] = {
                        "disallowed_paths": len(parsed.get("disallowed_paths", [])),
                        "sitemaps": len(parsed.get("sitemaps", [])),
                        "crawl_delay": parsed.get("crawl_delay")
                    }
        else:
            structure_analysis["structure_issues"].append("No robots.txt found")
        
        sitemap_info = endpoint_discovery.get("/sitemap.xml", {})
        if sitemap_info and sitemap_info.get("accessible", False):
            structure_analysis["content_metrics"]["sitemap"] = "Present"
            structure_analysis["accessibility_score"] += 10
        else:
            structure_analysis["structure_issues"].append("No sitemap.xml found")
        
        # Check for security.txt
        security_txt = endpoint_discovery.get("/security.txt", {}) or endpoint_discovery.get("/.well-known/security.txt", {})
        if security_txt and security_txt.get("accessible", False):
            structure_analysis["content_metrics"]["security_txt"] = "Present"
            structure_analysis["accessibility_score"] += 5
        
        # Check for humans.txt
        humans_txt = endpoint_discovery.get("/humans.txt", {})
        if humans_txt and humans_txt.get("accessible", False):
            structure_analysis["content_metrics"]["humans_txt"] = "Present"
        
        # Analyze favicon
        favicon = endpoint_discovery.get("/favicon.ico", {})
        if favicon and favicon.get("accessible", False):
            structure_analysis["content_metrics"]["favicon"] = "Present"
            structure_analysis["accessibility_score"] += 5
        
        # Generate recommendations
        if structure_analysis["accessibility_score"] < 20:
            structure_analysis["recommendations"].append("Improve website structure and accessibility")
        if "/robots.txt" not in [k for k, v in endpoint_discovery.items() if v.get("accessible")]:
            structure_analysis["recommendations"].append("Add robots.txt file")
        if "/sitemap.xml" not in [k for k, v in endpoint_discovery.items() if v.get("accessible")]:
            structure_analysis["recommendations"].append("Add XML sitemap")
        
        return structure_analysis
    
    def _analyze_social_integration(self, results):
        """Analyze social media integration and presence"""
        social_analysis = {
            "social_presence_score": 0,
            "detected_platforms": [],
            "integration_methods": [],
            "recommendations": []
        }
        
        # Check HTTP content for social media integration
        http_data = results.get("http", {})
        if isinstance(http_data, dict):
            data = http_data.get("data", {})
            if isinstance(data, dict):
                url_analysis = data.get("url_analysis", {})
                
                for url, url_info in url_analysis.items():
                    if isinstance(url_info, dict) and "content_analysis" in url_info:
                        # This would need to be implemented in the HTTP collector
                        # For now, we'll use technology detection data
                        pass
        
        # Check technology detection for social plugins
        tech_data = results.get("tech", {})
        if isinstance(tech_data, dict):
            data = tech_data.get("data", {})
            if isinstance(data, dict):
                content_analysis = data.get("content_analysis", {})
                
                social_plugins = content_analysis.get("social_plugins", [])
                for platform in social_plugins:
                    social_analysis["detected_platforms"].append(platform)
                    social_analysis["social_presence_score"] += 10
                
                if social_plugins:
                    social_analysis["integration_methods"].append("Social media plugins detected")
        
        # Check discovered social media accounts
        # This would come from a social media analyzer if implemented
        
        return social_analysis
    
    def _analyze_metadata(self, results, discovered_data):
        """Analyze discovered metadata and information"""
        metadata_analysis = {
            "data_summary": {},
            "discovery_sources": {},
            "data_quality": {},
            "privacy_considerations": []
        }
        
        # Summarize discovered data
        metadata_analysis["data_summary"] = {
            "subdomains": len(discovered_data.get("subdomains", set())),
            "emails": len(discovered_data.get("emails", set())),
            "ip_addresses": len(discovered_data.get("ip_addresses", set()))
        }
        
        # Analyze data sources
        for collector_name, collector_data in results.items():
            if isinstance(collector_data, dict):
                if "data" in collector_data:
                    metadata_analysis["discovery_sources"][collector_name] = "Success"
                elif "error" in collector_data:
                    metadata_analysis["discovery_sources"][collector_name] = "Failed"
        
        # Data quality assessment
        total_data_points = sum(metadata_analysis["data_summary"].values())
        if total_data_points > 20:
            metadata_analysis["data_quality"]["assessment"] = "Rich data available"
        elif total_data_points > 10:
            metadata_analysis["data_quality"]["assessment"] = "Moderate data available"
        else:
            metadata_analysis["data_quality"]["assessment"] = "Limited data available"
        
        # Privacy considerations
        emails = discovered_data.get("emails", set())
        if emails:
            metadata_analysis["privacy_considerations"].append(f"{len(emails)} email addresses discovered")
        
        subdomains = discovered_data.get("subdomains", set())
        if len(subdomains) > 10:
            metadata_analysis["privacy_considerations"].append(f"Large number of subdomains ({len(subdomains)}) may indicate complex infrastructure")
        
        return metadata_analysis
    
    def _is_notable_technology(self, tech):
        """Check if a technology is notable/popular"""
        notable_technologies = [
            "wordpress", "drupal", "joomla", "react", "angular", "vue",
            "bootstrap", "jquery", "cloudflare", "google analytics",
            "nginx", "apache", "php", "python", "nodejs"
        ]
        return any(notable in tech.lower() for notable in notable_technologies)
    
    def _is_backend_framework(self, framework):
        """Check if framework is backend"""
        backend_frameworks = [
            "django", "flask", "laravel", "symfony", "spring", "express",
            "rails", "asp.net", "php", "python", "nodejs", "java"
        ]
        return any(backend in framework.lower() for backend in backend_frameworks)
    
    def _is_frontend_framework(self, framework):
        """Check if framework is frontend"""
        frontend_frameworks = [
            "react", "angular", "vue", "ember", "backbone", "bootstrap",
            "foundation", "materialize", "bulma"
        ]
        return any(frontend in framework.lower() for frontend in frontend_frameworks)
    
    def _detect_modern_stack(self, technologies):
        """Detect if using modern technology stack"""
        modern_indicators = [
            "react", "angular", "vue", "node", "webpack", "babel",
            "typescript", "sass", "less", "docker", "kubernetes"
        ]
        
        modern_count = sum(1 for tech in technologies 
                          if any(modern in tech.lower() for modern in modern_indicators))
        
        if modern_count >= 3:
            return "Modern stack detected"
        elif modern_count >= 1:
            return "Some modern technologies"
        else:
            return "Traditional stack"
    
    def _analyze_tech_security(self, tech_summary):
        """Analyze security implications of detected technologies"""
        security_implications = []
        
        if not isinstance(tech_summary, dict):
            return security_implications
        
        # Check for outdated or vulnerable technologies
        cms_list = tech_summary.get("cms", [])
        for cms in cms_list:
            if "wordpress" in cms.lower():
                security_implications.append("WordPress detected - ensure plugins and core are updated")
            elif "drupal" in cms.lower():
                security_implications.append("Drupal detected - monitor for security updates")
            elif "joomla" in cms.lower():
                security_implications.append("Joomla detected - keep extensions updated")
        
        # Check for development/debugging tools in production
        js_libraries = tech_summary.get("javascript_libraries", [])
        for lib in js_libraries:
            if "debug" in lib.lower() or "dev" in lib.lower():
                security_implications.append(f"Development library detected in production: {lib}")
        
        return security_implications