#!/usr/bin/env python3
"""
Port Scanning Collector

Performs basic port scanning on discovered IP addresses:
- Common port scanning
- Service detection
- Banner grabbing
- Protocol identification
"""

import socket
import threading
import dns.resolver
from concurrent.futures import ThreadPoolExecutor, as_completed
from .base_collector import BaseCollector


class PortCollector(BaseCollector):
    """Collector for port scanning and service detection"""
    
    def __init__(self, domain, config, logger):
        super().__init__(domain, config, logger)
        
        # Common ports to scan
        self.common_ports = [
            21,    # FTP
            22,    # SSH
            23,    # Telnet
            25,    # SMTP
            53,    # DNS
            80,    # HTTP
            110,   # POP3
            135,   # RPC
            139,   # NetBIOS
            143,   # IMAP
            443,   # HTTPS
            993,   # IMAPS
            995,   # POP3S
            1433,  # SQL Server
            1521,  # Oracle
            2049,  # NFS
            3306,  # MySQL
            3389,  # RDP
            5432,  # PostgreSQL
            5900,  # VNC
            8080,  # HTTP Alt
            8443   # HTTPS Alt
        ]
        
        # Extended port list for comprehensive scanning
        self.extended_ports = self.common_ports + [
            20, 69, 79, 88, 111, 119, 161, 194, 389, 427, 464, 515, 543, 544, 548,
            631, 636, 873, 902, 993, 995, 1025, 1026, 1027, 1028, 1080, 1194, 1723,
            2082, 2083, 2086, 2087, 2095, 2096, 2222, 3000, 3128, 3306, 4444, 5000,
            5432, 5984, 6379, 7001, 8000, 8008, 8080, 8088, 8443, 8888, 9000, 9200,
            9443, 10000, 27017, 50070
        ]
        
        # Service identification patterns
        self.service_patterns = {
            21: 'FTP',
            22: 'SSH',
            23: 'Telnet',
            25: 'SMTP',
            53: 'DNS',
            80: 'HTTP',
            110: 'POP3',
            135: 'RPC',
            139: 'NetBIOS-SSN',
            143: 'IMAP',
            443: 'HTTPS',
            993: 'IMAPS',
            995: 'POP3S',
            1433: 'MS-SQL',
            1521: 'Oracle',
            2049: 'NFS',
            3306: 'MySQL',
            3389: 'RDP',
            5432: 'PostgreSQL',
            5900: 'VNC',
            8080: 'HTTP-Alt',
            8443: 'HTTPS-Alt'
        }
    
    def collect(self):
        """Perform port scanning on discovered IP addresses"""
        self.log_start("port scanning")
        
        try:
            # Get IP addresses to scan
            ip_addresses = self._get_target_ips()
            
            if not ip_addresses:
                return self.format_success_result({
                    "message": "No IP addresses found to scan",
                    "scanned_ips": [],
                    "open_ports": {}
                })
            
            # Choose port list based on scan type
            ports_to_scan = self.common_ports if self.is_quick_scan() else self.extended_ports
            
            # Perform port scanning
            scan_results = {}
            for ip in ip_addresses[:3]:  # Limit to first 3 IPs
                self.logger.info(f"Scanning {ip}...")
                ports = self._scan_ip(ip, ports_to_scan)
                if ports:
                    scan_results[ip] = ports
            
            # Analyze results
            analysis = self._analyze_scan_results(scan_results)
            
            result = {
                "scanned_ips": ip_addresses,
                "total_open_ports": sum(len(ports) for ports in scan_results.values()),
                "open_ports": scan_results,
                "analysis": analysis,
                "scan_type": "quick" if self.is_quick_scan() else "comprehensive"
            }
            
            self.log_success("port scanning", result["total_open_ports"])
            return self.format_success_result(result)
            
        except Exception as e:
            return self.handle_error("port scanning", e)
    
    def _get_target_ips(self):
        """Get IP addresses to scan"""
        ip_addresses = []
        
        # Get IPs from discovered data
        discovered_ips = list(self.discovered_data.get('ip_addresses', set()))
        ip_addresses.extend(discovered_ips)
        
        # If no discovered IPs, resolve domain directly
        if not ip_addresses:
            try:
                resolver = dns.resolver.Resolver()
                resolver.timeout = self.timeout
                
                # A records
                try:
                    answers = resolver.resolve(self.domain, 'A')
                    ip_addresses.extend([str(answer) for answer in answers])
                except Exception:
                    pass
                
                # AAAA records (IPv6)
                try:
                    answers = resolver.resolve(self.domain, 'AAAA')
                    ip_addresses.extend([str(answer) for answer in answers])
                except Exception:
                    pass
                    
            except Exception as e:
                self.logger.warning(f"Failed to resolve domain IPs: {e}")
        
        # Remove duplicates and return
        return list(set(ip_addresses))
    
    def _scan_ip(self, ip, ports):
        """Scan ports on a specific IP address"""
        open_ports = []
        
        def scan_port(port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.timeout / 10)  # Quick timeout for port scanning
                result = sock.connect_ex((ip, port))
                sock.close()
                
                if result == 0:
                    # Port is open, try to grab banner
                    port_info = {
                        "port": port,
                        "state": "open",
                        "service": self.service_patterns.get(port, "unknown"),
                        "banner": self._grab_banner(ip, port)
                    }
                    return port_info
                
            except Exception:
                pass
            
            return None
        
        # Use threading for concurrent port scanning
        max_workers = min(50, len(ports))  # Limit concurrent connections
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_port = {executor.submit(scan_port, port): port for port in ports}
            
            for future in as_completed(future_to_port):
                result = future.result()
                if result:
                    open_ports.append(result)
        
        # Sort by port number
        return sorted(open_ports, key=lambda x: x["port"])
    
    def _grab_banner(self, ip, port):
        """Attempt to grab service banner"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            sock.connect((ip, port))
            
            # Send basic requests based on port
            if port == 80:
                sock.send(b"GET / HTTP/1.1\r\nHost: " + self.domain.encode() + b"\r\n\r\n")
            elif port == 443:
                # For HTTPS, we'd need SSL context, skip banner for now
                sock.close()
                return "HTTPS (banner not captured)"
            elif port in [21, 22, 23, 25]:
                # These services typically send a banner upon connection
                pass
            else:
                # Send a generic probe
                sock.send(b"\r\n")
            
            # Receive banner
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            
            # Clean up banner (first line only, max 100 chars)
            if banner:
                banner = banner.split('\n')[0][:100]
                return banner
            
        except Exception:
            pass
        
        return ""
    
    def _analyze_scan_results(self, scan_results):
        """Analyze port scan results for security insights"""
        analysis = {
            "security_issues": [],
            "interesting_ports": [],
            "common_services": [],
            "recommendations": []
        }
        
        for ip, ports in scan_results.items():
            for port_info in ports:
                port = port_info["port"]
                service = port_info["service"]
                banner = port_info.get("banner", "")
                
                # Check for potentially risky services
                risky_ports = {
                    21: "FTP - Often misconfigured, check for anonymous access",
                    23: "Telnet - Insecure protocol, should use SSH instead",
                    135: "RPC - Windows service, ensure proper firewall rules",
                    139: "NetBIOS - Windows file sharing, security risk if exposed",
                    1433: "SQL Server - Database should not be directly accessible",
                    3306: "MySQL - Database should not be directly accessible",
                    3389: "RDP - Remote desktop, ensure strong authentication",
                    5432: "PostgreSQL - Database should not be directly accessible",
                    5900: "VNC - Remote desktop, often has weak authentication"
                }
                
                if port in risky_ports:
                    analysis["security_issues"].append({
                        "ip": ip,
                        "port": port,
                        "service": service,
                        "issue": risky_ports[port]
                    })
                
                # Identify interesting/unusual ports
                if port not in [80, 443, 22, 25, 53]:
                    analysis["interesting_ports"].append({
                        "ip": ip,
                        "port": port,
                        "service": service,
                        "banner": banner
                    })
                
                # Common web services
                if port in [80, 443, 8080, 8443]:
                    analysis["common_services"].append({
                        "ip": ip,
                        "port": port,
                        "service": service,
                        "type": "web"
                    })
                
                # Check banner for version information
                if banner:
                    # Look for version patterns that might indicate outdated software
                    version_patterns = [
                        r'(\d+\.\d+\.\d+)',  # x.y.z version pattern
                        r'version\s+(\d+\.\d+)',  # "version x.y" pattern
                    ]
                    
                    for pattern in version_patterns:
                        import re
                        match = re.search(pattern, banner.lower())
                        if match:
                            analysis["interesting_ports"][-1]["detected_version"] = match.group(1)
                            break
        
        # Generate recommendations
        if analysis["security_issues"]:
            analysis["recommendations"].append("Review exposed services for security implications")
        
        if any(port["port"] in [21, 23] for ip_ports in scan_results.values() for port in ip_ports):
            analysis["recommendations"].append("Consider disabling insecure protocols (FTP, Telnet)")
        
        if any(port["port"] in [1433, 3306, 5432] for ip_ports in scan_results.values() for port in ip_ports):
            analysis["recommendations"].append("Database services should not be directly accessible from the internet")
        
        return analysis