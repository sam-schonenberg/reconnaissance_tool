#!/usr/bin/env python3
"""
Technology Stack Detection Collector

Detects web technologies using multiple methods:
- builtwith library for comprehensive detection
- HTTP header analysis
- HTML content analysis
- JavaScript library detection
- CSS framework detection
"""

import requests
import builtwith
import re
from .base_collector import BaseCollector


class TechCollector(BaseCollector):
    """Collector for technology stack detection"""
    
    def __init__(self, domain, config, logger):
        super().__init__(domain, config, logger)
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
    
    def collect(self):
        """Detect technologies used by the target domain"""
        self.log_start("technology detection")
        
        try:
            result = {}
            
            # Method 1: builtwith library
            result['builtwith'] = self._builtwith_detection()
            
            # Method 2: HTTP header analysis
            result['header_analysis'] = self._header_analysis()
            
            # Method 3: Content analysis
            result['content_analysis'] = self._content_analysis()
            
            # Method 4: JavaScript framework detection
            result['javascript_frameworks'] = self._javascript_detection()
            
            # Method 5: CSS framework detection
            result['css_frameworks'] = self._css_detection()
            
            # Method 6: Server technology detection
            result['server_technologies'] = self._server_detection()
            
            # Consolidate findings
            result['summary'] = self._consolidate_technologies(result)
            
            self.log_success("technology detection")
            return self.format_success_result(result)
            
        except Exception as e:
            return self.handle_error("technology detection", e)
    
    def _builtwith_detection(self):
        """Use builtwith library for technology detection"""
        try:
            url = f"https://{self.domain}"
            technologies = builtwith.parse(url)
            
            # Clean up the results
            cleaned_technologies = {}
            for category, tech_list in technologies.items():
                if tech_list:  # Only include non-empty categories
                    # Convert to list of strings for consistency
                    cleaned_list = []
                    for tech in tech_list:
                        if isinstance(tech, dict):
                            # Extract name and version if available
                            name = tech.get('name', str(tech))
                            version = tech.get('version', '')
                            if version:
                                cleaned_list.append(f"{name} {version}")
                            else:
                                cleaned_list.append(name)
                        else:
                            cleaned_list.append(str(tech))
                    
                    cleaned_technologies[category] = cleaned_list
            
            return cleaned_technologies
            
        except Exception as e:
            return {"error": f"builtwith detection failed: {str(e)}"}
    
    def _header_analysis(self):
        """Analyze HTTP headers for technology indicators"""
        technologies = {
            'web_servers': [],
            'programming_languages': [],
            'frameworks': [],
            'cdn_services': [],
            'load_balancers': []
        }
        
        try:
            response = self.session.get(f"https://{self.domain}", timeout=self.timeout)
            headers = response.headers
            
            # Server header analysis
            server = headers.get('Server', '').lower()
            if server:
                if 'apache' in server:
                    technologies['web_servers'].append(f"Apache ({server})")
                elif 'nginx' in server:
                    technologies['web_servers'].append(f"Nginx ({server})")
                elif 'iis' in server:
                    technologies['web_servers'].append(f"Microsoft IIS ({server})")
                elif 'cloudflare' in server:
                    technologies['cdn_services'].append("Cloudflare")
                else:
                    technologies['web_servers'].append(server)
            
            # X-Powered-By header
            powered_by = headers.get('X-Powered-By', '')
            if powered_by:
                technologies['programming_languages'].append(powered_by)
                
                # Extract specific technologies
                if 'php' in powered_by.lower():
                    version_match = re.search(r'php/(\d+\.\d+\.\d+)', powered_by, re.IGNORECASE)
                    if version_match:
                        technologies['programming_languages'].append(f"PHP {version_match.group(1)}")
                
                if 'asp.net' in powered_by.lower():
                    technologies['frameworks'].append("ASP.NET")
            
            # CDN detection from headers
            cdn_headers = {
                'cf-ray': 'Cloudflare',
                'x-amz-cf-id': 'Amazon CloudFront',
                'x-azure-ref': 'Azure CDN',
                'x-cache': 'Varnish Cache',
                'x-fastly-request-id': 'Fastly',
                'x-served-by': 'KeyCDN'
            }
            
            for header, cdn in cdn_headers.items():
                if header in headers:
                    if cdn not in technologies['cdn_services']:
                        technologies['cdn_services'].append(cdn)
            
            # Load balancer detection
            lb_headers = ['x-forwarded-for', 'x-real-ip', 'x-forwarded-proto']
            if any(header in headers for header in lb_headers):
                technologies['load_balancers'].append("Load Balancer (detected)")
            
            # Framework-specific headers
            framework_headers = {
                'x-drupal-cache': 'Drupal',
                'x-generator': 'Various CMS',
                'x-pingback': 'WordPress',
                'x-shopify-stage': 'Shopify'
            }
            
            for header, framework in framework_headers.items():
                if header in headers:
                    technologies['frameworks'].append(f"{framework} (from {header})")
        
        except Exception as e:
            technologies['error'] = str(e)
        
        return technologies
    
    def _content_analysis(self):
        """Analyze HTML content for technology indicators"""
        technologies = {
            'cms': [],
            'analytics': [],
            'advertising': [],
            'social_plugins': [],
            'payment_processors': []
        }
        
        try:
            response = self.session.get(f"https://{self.domain}", timeout=self.timeout)
            content = response.text.lower()
            
            # CMS Detection patterns
            cms_patterns = {
                'WordPress': [
                    r'wp-content', r'wp-includes', r'/wp-admin/', r'wp-json',
                    r'wordpress', r'wp_enqueue_script'
                ],
                'Drupal': [
                    r'drupal\.settings', r'sites/default/files', r'drupal\.js',
                    r'/sites/all/', r'misc/drupal.js'
                ],
                'Joomla': [
                    r'/administrator/', r'/components/com_', r'joomla',
                    r'/media/jui/', r'option=com_'
                ],
                'Magento': [
                    r'var/www/magento', r'mage\.cookies', r'magento',
                    r'/skin/frontend/', r'mage/cookies'
                ],
                'Shopify': [
                    r'cdn\.shopify\.com', r'shopify\.theme', r'shopify',
                    r'shopify_analytics'
                ],
                'Squarespace': [
                    r'squarespace', r'static1.squarespace.com'
                ],
                'Wix': [
                    r'wix\.com', r'wixstatic', r'wix_'
                ]
            }
            
            for cms, patterns in cms_patterns.items():
                if any(re.search(pattern, content) for pattern in patterns):
                    technologies['cms'].append(cms)
            
            # Analytics detection
            analytics_patterns = {
                'Google Analytics': [r'google-analytics', r'gtag\(', r'ga\('],
                'Google Tag Manager': [r'googletagmanager'],
                'Adobe Analytics': [r'omniture', r'adobe.*analytics'],
                'Hotjar': [r'hotjar'],
                'Mixpanel': [r'mixpanel'],
                'Facebook Pixel': [r'fbevents\.js', r'facebook.*pixel']
            }
            
            for analytics, patterns in analytics_patterns.items():
                if any(re.search(pattern, content) for pattern in patterns):
                    technologies['analytics'].append(analytics)
            
            # Social plugins
            social_patterns = {
                'Facebook': [r'facebook\.com/plugins', r'fb-root'],
                'Twitter': [r'platform\.twitter\.com', r'twitter-wjs'],
                'LinkedIn': [r'platform\.linkedin\.com'],
                'Pinterest': [r'pinterest\.com/js'],
                'Instagram': [r'instagram\.com/embed']
            }
            
            for social, patterns in social_patterns.items():
                if any(re.search(pattern, content) for pattern in patterns):
                    technologies['social_plugins'].append(social)
            
            # Payment processors
            payment_patterns = {
                'PayPal': [r'paypal', r'paypalobjects'],
                'Stripe': [r'stripe', r'js\.stripe\.com'],
                'Square': [r'squareup\.com'],
                'Shopify Payments': [r'shopify.*payment']
            }
            
            for payment, patterns in payment_patterns.items():
                if any(re.search(pattern, content) for pattern in patterns):
                    technologies['payment_processors'].append(payment)
        
        except Exception as e:
            technologies['error'] = str(e)
        
        return technologies
    
    def _javascript_detection(self):
        """Detect JavaScript frameworks and libraries"""
        technologies = []
        
        try:
            response = self.session.get(f"https://{self.domain}", timeout=self.timeout)
            content = response.text.lower()
            
            js_patterns = {
                'jQuery': [r'jquery', r'\$\(document\)\.ready'],
                'React': [r'react', r'reactdom', r'_react'],
                'Angular': [r'angular', r'ng-app', r'ng-controller'],
                'Vue.js': [r'vue\.js', r'v-if', r'v-for', r'__vue__'],
                'Bootstrap': [r'bootstrap', r'btn-primary', r'container-fluid'],
                'D3.js': [r'd3\.js', r'd3\.select'],
                'Lodash': [r'lodash', r'_\.'],
                'Moment.js': [r'moment\.js', r'moment\('],
                'Chart.js': [r'chart\.js'],
                'Three.js': [r'three\.js', r'three\.min\.js'],
                'Backbone.js': [r'backbone', r'backbone\.js'],
                'Ember.js': [r'ember', r'ember\.js'],
                'Knockout.js': [r'knockout', r'ko\.'],
                'Materialize': [r'materialize'],
                'Foundation': [r'foundation', r'zurb'],
                'Semantic UI': [r'semantic.*ui'],
                'Bulma': [r'bulma']
            }
            
            for tech, patterns in js_patterns.items():
                if any(re.search(pattern, content) for pattern in patterns):
                    technologies.append(tech)
        
        except Exception as e:
            technologies = [f"Error: {str(e)}"]
        
        return technologies
    
    def _css_detection(self):
        """Detect CSS frameworks"""
        technologies = []
        
        try:
            response = self.session.get(f"https://{self.domain}", timeout=self.timeout)
            content = response.text.lower()
            
            css_patterns = {
                'Bootstrap': [r'bootstrap', r'col-md-', r'btn-primary'],
                'Foundation': [r'foundation', r'row.*column'],
                'Bulma': [r'bulma', r'is-primary'],
                'Materialize': [r'materialize', r'waves-effect'],
                'Semantic UI': [r'semantic.*ui', r'ui.*button'],
                'Tailwind CSS': [r'tailwindcss', r'bg-blue-'],
                'Pure CSS': [r'purecss', r'pure-'],
                'UIKit': [r'uikit', r'uk-']
            }
            
            for tech, patterns in css_patterns.items():
                if any(re.search(pattern, content) for pattern in patterns):
                    technologies.append(tech)
        
        except Exception as e:
            technologies = [f"Error: {str(e)}"]
        
        return technologies
    
    def _server_detection(self):
        """Detect server-side technologies"""
        technologies = {
            'application_servers': [],
            'databases': [],
            'caching': [],
            'monitoring': []
        }
        
        try:
            response = self.session.get(f"https://{self.domain}", timeout=self.timeout)
            headers = response.headers
            content = response.text.lower()
            
            # Application server detection
            server_patterns = {
                'Tomcat': [r'tomcat'],
                'JBoss': [r'jboss'],
                'WebLogic': [r'weblogic'],
                'WebSphere': [r'websphere'],
                'Jetty': [r'jetty'],
                'Gunicorn': [r'gunicorn'],
                'uWSGI': [r'uwsgi']
            }
            
            server_header = headers.get('server', '').lower()
            for server, patterns in server_patterns.items():
                if any(pattern in server_header for pattern in patterns):
                    technologies['application_servers'].append(server)
            
            # Database technology hints
            db_patterns = {
                'MySQL': [r'mysql', r'phpmyadmin'],
                'PostgreSQL': [r'postgresql', r'postgres'],
                'MongoDB': [r'mongodb', r'mongo'],
                'Redis': [r'redis'],
                'Oracle': [r'oracle'],
                'SQL Server': [r'sql.*server', r'mssql']
            }
            
            for db, patterns in db_patterns.items():
                if any(re.search(pattern, content) for pattern in patterns):
                    technologies['databases'].append(db)
            
            # Caching technologies
            cache_headers = {
                'Varnish': 'x-varnish',
                'Redis': 'x-redis',
                'Memcached': 'x-memcached'
            }
            
            for cache, header in cache_headers.items():
                if header in headers:
                    technologies['caching'].append(cache)
        
        except Exception as e:
            technologies['error'] = str(e)
        
        return technologies
    
    def _consolidate_technologies(self, all_results):
        """Consolidate all technology findings into a summary"""
        consolidated = {
            'web_servers': set(),
            'programming_languages': set(),
            'frameworks': set(),
            'cms': set(),
            'javascript_libraries': set(),
            'css_frameworks': set(),
            'analytics': set(),
            'cdn_services': set(),
            'databases': set(),
            'confidence_scores': {}
        }
        
        # Combine results from all detection methods
        for method, results in all_results.items():
            if isinstance(results, dict) and 'error' not in results:
                for category, technologies in results.items():
                    if isinstance(technologies, list):
                        for tech in technologies:
                            if isinstance(tech, str) and tech.strip():
                                # Map to consolidated categories
                                if 'server' in category.lower():
                                    consolidated['web_servers'].add(tech)
                                elif 'cms' in category.lower():
                                    consolidated['cms'].add(tech)
                                elif 'javascript' in category.lower():
                                    consolidated['javascript_libraries'].add(tech)
                                elif 'css' in category.lower():
                                    consolidated['css_frameworks'].add(tech)
                                elif 'analytic' in category.lower():
                                    consolidated['analytics'].add(tech)
                                elif 'cdn' in category.lower():
                                    consolidated['cdn_services'].add(tech)
                                elif 'database' in category.lower():
                                    consolidated['databases'].add(tech)
                                elif 'framework' in category.lower():
                                    consolidated['frameworks'].add(tech)
                                elif 'language' in category.lower():
                                    consolidated['programming_languages'].add(tech)
        
        # Convert sets back to sorted lists
        for category in consolidated:
            if category != 'confidence_scores' and isinstance(consolidated[category], set):
                consolidated[category] = sorted(list(consolidated[category]))
        
        return consolidated