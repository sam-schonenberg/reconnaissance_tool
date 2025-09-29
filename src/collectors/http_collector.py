#!/usr/bin/env python3
"""
HTTP Analysis Collector

Collects HTTP-related information including:
- HTTP headers and security headers
- Response analysis
- Common endpoint discovery
- Technology detection from HTTP responses
"""

import requests
import re
from urllib.parse import urljoin, urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from .base_collector import BaseCollector


class HttpCollector(BaseCollector):
    """Collector for HTTP analysis and web reconnaissance"""
    
    def __init__(self, domain, config, logger):
        super().__init__(domain, config, logger)
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Accept-Encoding': 'gzip, deflate',
            'Connection': 'keep-alive',
            'Upgrade-Insecure-Requests': '1'
        })
    
    def collect(self):
        """Collect HTTP information and analyze web presence"""
        self.log_start("HTTP analysis")
        
        try:
            result = {}
            
            # Test multiple URL variants
            result['url_analysis'] = self._analyze_urls()
            
            # Discover common endpoints
            result['endpoint_discovery'] = self._discover_endpoints()
            
            # Analyze security headers
            result['security_headers'] = self._analyze_security_headers()
            
            # Extract technology information
            result['technology_detection'] = self._detect_technologies()
            
            # Extract emails from web content
            emails = self._extract_emails_from_content()
            if emails:
                result['emails'] = emails
                self.discovered_data['emails'].update(emails)
            
            self.log_success("HTTP analysis")
            return self.format_success_result(result)
            
        except Exception as e:
            return self.handle_error("HTTP analysis", e)
    
    def _analyze_urls(self):
        """Analyze different URL variants of the domain"""
        test_urls = [
            f"https://{self.domain}",
            f"http://{self.domain}",
            f"https://www.{self.domain}",
            f"http://www.{self.domain}"
        ]
        
        url_results = {}
        
        for url in test_urls:
            try:
                response = self.session.get(
                    url, 
                    timeout=self.timeout, 
                    allow_redirects=True,
                    verify=False  # We'll analyze certificates separately
                )
                
                url_info = {
                    "status_code": response.status_code,
                    "final_url": response.url,
                    "headers": dict(response.headers),
                    "redirect_chain": [r.url for r in response.history],
                    "content_type": response.headers.get('Content-Type', ''),
                    "content_length": len(response.content),
                    "response_time_ms": round(response.elapsed.total_seconds() * 1000, 2),
                    "cookies": self._analyze_cookies(response.cookies),
                    "server_info": self._extract_server_info(response.headers)
                }
                
                # Basic content analysis for successful responses
                if response.status_code == 200 and response.text:
                    content_info = self._analyze_content(response.text, url)
                    url_info.update(content_info)
                
                url_results[url] = url_info
                
            except requests.exceptions.RequestException as e:
                url_results[url] = {"error": f"Request failed: {str(e)}"}
            except Exception as e:
                url_results[url] = {"error": f"Analysis failed: {str(e)}"}
        
        return url_results
    
    def _discover_endpoints(self):
        """Discover common endpoints and files"""
        common_paths = [
            '/robots.txt', '/sitemap.xml', '/sitemap.txt',
            '/.well-known/security.txt', '/security.txt',
            '/humans.txt', '/favicon.ico', '/.htaccess',
            '/admin', '/login', '/api', '/api/v1',
            '/swagger', '/docs', '/documentation',
            '/wp-admin', '/wp-login.php', '/wp-config.php',
            '/phpmyadmin', '/cpanel', '/webmail',
            '/.env', '/config.php', '/web.config',
            '/crossdomain.xml', '/clientaccesspolicy.xml'
        ]
        
        endpoints = {}
        base_urls = [f"https://{self.domain}", f"http://{self.domain}"]
        
        def check_endpoint(base_url, path):
            try:
                url = base_url + path
                response = self.session.head(
                    url, 
                    timeout=self.timeout/2, 
                    allow_redirects=False
                )
                
                result = {
                    "url": url,
                    "status_code": response.status_code,
                    "headers": dict(response.headers),
                    "accessible": response.status_code in [200, 301, 302, 403]
                }
                
                # Get content for certain successful responses
                if response.status_code == 200 and path in ['/robots.txt', '/sitemap.xml', '/security.txt', '/humans.txt']:
                    try:
                        content_response = self.session.get(url, timeout=self.timeout/2)
                        if content_response.status_code == 200:
                            content = content_response.text[:2000]  # Limit content
                            result["content"] = content
                            
                            # Parse robots.txt for additional paths
                            if path == '/robots.txt':
                                result["parsed_robots"] = self._parse_robots_txt(content)
                    except Exception:
                        pass
                
                return path, result
                
            except Exception:
                return path, None
        
        # Use threading for faster endpoint discovery
        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = []
            for base_url in base_urls[:1]:  # Test HTTPS first
                for path in common_paths:
                    future = executor.submit(check_endpoint, base_url, path)
                    futures.append(future)
            
            for future in as_completed(futures):
                try:
                    path, result = future.result()
                    if result:
                        endpoints[path] = result
                except Exception:
                    continue
        
        return endpoints
    
    def _analyze_security_headers(self):
        """Analyze HTTP security headers"""
        try:
            response = self.session.get(f"https://{self.domain}", timeout=self.timeout)
            headers = response.headers
            
            security_headers = {
                'Strict-Transport-Security': headers.get('Strict-Transport-Security'),
                'Content-Security-Policy': headers.get('Content-Security-Policy'),
                'X-Frame-Options': headers.get('X-Frame-Options'),
                'X-Content-Type-Options': headers.get('X-Content-Type-Options'),
                'X-XSS-Protection': headers.get('X-XSS-Protection'),
                'Referrer-Policy': headers.get('Referrer-Policy'),
                'Permissions-Policy': headers.get('Permissions-Policy'),
                'Feature-Policy': headers.get('Feature-Policy')
            }
            
            # Analyze security posture
            analysis = self._analyze_security_posture(security_headers)
            
            return {
                "headers": {k: v for k, v in security_headers.items() if v is not None},
                "missing_headers": [k for k, v in security_headers.items() if v is None],
                "analysis": analysis
            }
            
        except Exception as e:
            return {"error": f"Security header analysis failed: {str(e)}"}
    
    def _detect_technologies(self):
        """Detect web technologies from HTTP responses"""
        technologies = {
            'servers': [],
            'frameworks': [],
            'cms': [],
            'javascript_libraries': [],
            'analytics': [],
            'cdn': []
        }
        
        try:
            response = self.session.get(f"https://{self.domain}", timeout=self.timeout)
            headers = response.headers
            content = response.text
            
            # Server detection
            server_header = headers.get('Server', '').lower()
            if 'apache' in server_header:
                technologies['servers'].append('Apache')
            elif 'nginx' in server_header:
                technologies['servers'].append('Nginx')
            elif 'iis' in server_header:
                technologies['servers'].append('Microsoft IIS')
            
            # Framework detection from headers
            powered_by = headers.get('X-Powered-By', '')
            if powered_by:
                technologies['frameworks'].append(powered_by)
            
            # CDN detection
            if 'cf-ray' in headers:
                technologies['cdn'].append('Cloudflare')
            elif 'x-amz-cf-id' in headers:
                technologies['cdn'].append('Amazon CloudFront')
            elif 'x-azure-ref' in headers:
                technologies['cdn'].append('Azure CDN')
            
            # Content-based detection
            content_technologies = self._detect_from_content(content)
            for category, techs in content_technologies.items():
                technologies[category].extend(techs)
            
        except Exception as e:
            technologies['error'] = str(e)
        
        return technologies
    
    def _detect_from_content(self, content):
        """Detect technologies from HTML content"""
        technologies = {
            'cms': [],
            'frameworks': [],
            'javascript_libraries': [],
            'analytics': []
        }
        
        # CMS Detection
        cms_patterns = {
            'WordPress': [r'wp-content', r'wp-includes', r'/wp-admin/'],
            'Drupal': [r'Drupal\.settings', r'sites/default/files'],
            'Joomla': [r'/administrator/', r'/components/com_'],
            'Magento': [r'var/www/magento', r'Mage\.Cookies'],
            'Shopify': [r'cdn\.shopify\.com', r'Shopify\.theme']
        }
        
        for cms, patterns in cms_patterns.items():
            if any(re.search(pattern, content, re.IGNORECASE) for pattern in patterns):
                technologies['cms'].append(cms)
        
        # JavaScript Libraries
        js_patterns = {
            'jQuery': r'jquery',
            'React': r'react',
            'Angular': r'angular',
            'Vue.js': r'vue\.js',
            'Bootstrap': r'bootstrap',
            'D3.js': r'd3\.js'
        }
        
        for lib, pattern in js_patterns.items():
            if re.search(pattern, content, re.IGNORECASE):
                technologies['javascript_libraries'].append(lib)
        
        # Analytics
        analytics_patterns = {
            'Google Analytics': r'google-analytics|gtag\(',
            'Google Tag Manager': r'googletagmanager',
            'Facebook Pixel': r'fbevents\.js',
            'Hotjar': r'hotjar'
        }
        
        for analytics, pattern in analytics_patterns.items():
            if re.search(pattern, content, re.IGNORECASE):
                technologies['analytics'].append(analytics)
        
        return technologies
    
    def _analyze_content(self, content, url):
        """Analyze HTML content for metadata and information"""
        content_info = {
            "title": "",
            "meta_description": "",
            "meta_keywords": "",
            "language": "",
            "charset": "",
            "generator": ""
        }
        
        # Extract title
        title_match = re.search(r'<title[^>]*>([^<]*)</title>', content, re.IGNORECASE)
        if title_match:
            content_info["title"] = title_match.group(1).strip()
        
        # Extract meta tags
        meta_patterns = {
            "meta_description": r'<meta\s+name=["\']description["\']\s+content=["\']([^"\']*)["\']',
            "meta_keywords": r'<meta\s+name=["\']keywords["\']\s+content=["\']([^"\']*)["\']',
            "language": r'<meta\s+name=["\']language["\']\s+content=["\']([^"\']*)["\']',
            "generator": r'<meta\s+name=["\']generator["\']\s+content=["\']([^"\']*)["\']'
        }
        
        for key, pattern in meta_patterns.items():
            match = re.search(pattern, content, re.IGNORECASE)
            if match:
                content_info[key] = match.group(1).strip()
        
        # Extract charset
        charset_match = re.search(r'<meta\s+charset=["\']([^"\']*)["\']', content, re.IGNORECASE)
        if charset_match:
            content_info["charset"] = charset_match.group(1).strip()
        
        return {"content_analysis": content_info}
    
    def _analyze_cookies(self, cookies):
        """Analyze HTTP cookies for security and functionality"""
        cookie_analysis = []
        
        for cookie in cookies:
            cookie_info = {
                "name": cookie.name,
                "domain": cookie.domain,
                "path": cookie.path,
                "secure": cookie.secure,
                "httponly": getattr(cookie, 'httponly', False),
                "expires": cookie.expires,
                "value_length": len(cookie.value)
            }
            cookie_analysis.append(cookie_info)
        
        return cookie_analysis
    
    def _extract_server_info(self, headers):
        """Extract server information from headers"""
        return {
            "server": headers.get('Server'),
            "powered_by": headers.get('X-Powered-By'),
            "aspnet_version": headers.get('X-AspNet-Version'),
            "php_version": self._extract_php_version(headers.get('X-Powered-By', ''))
        }
    
    def _extract_php_version(self, powered_by):
        """Extract PHP version from X-Powered-By header"""
        if 'php' in powered_by.lower():
            version_match = re.search(r'php/(\d+\.\d+\.\d+)', powered_by, re.IGNORECASE)
            if version_match:
                return version_match.group(1)
        return None
    
    def _parse_robots_txt(self, content):
        """Parse robots.txt for additional paths and information"""
        parsed = {
            "user_agents": [],
            "disallowed_paths": [],
            "allowed_paths": [],
            "sitemaps": [],
            "crawl_delay": None
        }
        
        current_user_agent = "*"
        
        for line in content.split('\n'):
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            
            if line.lower().startswith('user-agent:'):
                current_user_agent = line.split(':', 1)[1].strip()
                if current_user_agent not in parsed["user_agents"]:
                    parsed["user_agents"].append(current_user_agent)
            
            elif line.lower().startswith('disallow:'):
                path = line.split(':', 1)[1].strip()
                if path and path not in parsed["disallowed_paths"]:
                    parsed["disallowed_paths"].append(path)
            
            elif line.lower().startswith('allow:'):
                path = line.split(':', 1)[1].strip()
                if path and path not in parsed["allowed_paths"]:
                    parsed["allowed_paths"].append(path)
            
            elif line.lower().startswith('sitemap:'):
                sitemap = line.split(':', 1)[1].strip()
                if sitemap and sitemap not in parsed["sitemaps"]:
                    parsed["sitemaps"].append(sitemap)
            
            elif line.lower().startswith('crawl-delay:'):
                try:
                    parsed["crawl_delay"] = int(line.split(':', 1)[1].strip())
                except ValueError:
                    pass
        
        return parsed
    
    def _extract_emails_from_content(self):
        """Extract email addresses from web content"""
        emails = set()
        
        try:
            response = self.session.get(f"https://{self.domain}", timeout=self.timeout)
            if response.status_code == 200:
                content = response.text
                
                # Email regex pattern
                email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
                found_emails = re.findall(email_pattern, content)
                
                # Filter and validate emails
                for email in found_emails:
                    email = email.lower().strip()
                    # Basic validation and exclude common false positives
                    if (email and '@' in email and 
                        not email.endswith('.png') and 
                        not email.endswith('.jpg') and
                        not email.endswith('.gif') and
                        not 'example@' in email and
                        not 'test@' in email):
                        emails.add(email)
        
        except Exception as e:
            self.logger.debug(f"Error extracting emails from content: {e}")
        
        return list(emails)
    
    def _analyze_security_posture(self, security_headers):
        """Analyze security posture based on security headers"""
        analysis = {
            "score": 100,
            "issues": [],
            "recommendations": []
        }
        
        # Check for HSTS
        if not security_headers.get('Strict-Transport-Security'):
            analysis["issues"].append("Missing HSTS header")
            analysis["recommendations"].append("Add Strict-Transport-Security header")
            analysis["score"] -= 15
        
        # Check for CSP
        if not security_headers.get('Content-Security-Policy'):
            analysis["issues"].append("Missing Content Security Policy")
            analysis["recommendations"].append("Implement Content Security Policy")
            analysis["score"] -= 20
        
        # Check for X-Frame-Options
        if not security_headers.get('X-Frame-Options'):
            analysis["issues"].append("Missing X-Frame-Options header")
            analysis["recommendations"].append("Add X-Frame-Options header to prevent clickjacking")
            analysis["score"] -= 10
        
        # Check for X-Content-Type-Options
        if not security_headers.get('X-Content-Type-Options'):
            analysis["issues"].append("Missing X-Content-Type-Options header")
            analysis["recommendations"].append("Add X-Content-Type-Options: nosniff")
            analysis["score"] -= 10
        
        # Check for Referrer Policy
        if not security_headers.get('Referrer-Policy'):
            analysis["issues"].append("Missing Referrer-Policy header")
            analysis["recommendations"].append("Add Referrer-Policy header")
            analysis["score"] -= 5
        
        return analysis