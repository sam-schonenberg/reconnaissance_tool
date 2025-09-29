#!/usr/bin/env python3
"""
Search History Manager

Manages the history of reconnaissance scans, storing domain search history
in a JSON file for easy reference and tracking.
"""

import json
import datetime
from pathlib import Path
from typing import Dict, List, Optional


class SearchHistory:
    """Manages search history for the reconnaissance tool"""
    
    def __init__(self, history_file: str = "search_history.json"):
        self.history_file = Path(history_file)
        self.history_data = self._load_history()
    
    def _load_history(self) -> Dict:
        """Load existing search history from file"""
        if self.history_file.exists():
            try:
                with open(self.history_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    # Ensure the structure is correct
                    if isinstance(data, dict) and 'searches' in data:
                        return data
            except (json.JSONDecodeError, FileNotFoundError):
                pass
        
        # Return default structure if file doesn't exist or is corrupted
        return {
            "version": "1.0",
            "created": datetime.datetime.utcnow().isoformat() + "Z",
            "total_searches": 0,
            "searches": []
        }
    
    def _save_history(self) -> None:
        """Save search history to file"""
        try:
            # Update metadata
            self.history_data["total_searches"] = len(self.history_data["searches"])
            self.history_data["last_updated"] = datetime.datetime.utcnow().isoformat() + "Z"
            
            # Write to file with pretty formatting
            with open(self.history_file, 'w', encoding='utf-8') as f:
                json.dump(self.history_data, f, indent=2, ensure_ascii=False)
        except Exception as e:
            print(f"Warning: Could not save search history: {e}")
    
    def add_search(self, domain: str, scan_config: Dict, results_summary: Dict, output_dir: str) -> None:
        """Add a new search to the history"""
        search_entry = {
            "id": len(self.history_data["searches"]) + 1,
            "domain": domain.lower(),
            "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
            "scan_config": {
                "collectors_used": scan_config.get("collectors_used", []),
                "analyzers_used": scan_config.get("analyzers_used", []),
                "output_formats": scan_config.get("output_formats", []),
                "quick_scan": scan_config.get("quick_scan", False),
                "skip_apis": scan_config.get("skip_apis", False),
                "verbose": scan_config.get("verbose", False)
            },
            "results": {
                "subdomains_found": results_summary.get("subdomains_found", 0),
                "emails_found": results_summary.get("emails_found", 0),
                "ip_addresses_found": results_summary.get("ip_addresses_found", 0),
                "security_score": results_summary.get("security_score"),
                "security_grade": results_summary.get("security_grade"),
                "technologies_detected": results_summary.get("technologies_detected", 0),
                "ports_found": results_summary.get("ports_found", 0),
                "api_calls_made": results_summary.get("api_calls_made", 0)
            },
            "output": {
                "directory": str(output_dir),
                "reports_generated": results_summary.get("reports_generated", [])
            },
            "duration_seconds": results_summary.get("duration_seconds", 0),
            "status": results_summary.get("status", "completed")
        }
        
        # Add to history
        self.history_data["searches"].append(search_entry)
        
        # Keep only last 100 searches to prevent file from growing too large
        if len(self.history_data["searches"]) > 100:
            self.history_data["searches"] = self.history_data["searches"][-100:]
        
        # Save to file
        self._save_history()
    
    def get_search_history(self, limit: Optional[int] = None) -> List[Dict]:
        """Get search history, optionally limited to recent entries"""
        searches = self.history_data["searches"]
        
        if limit:
            return searches[-limit:]
        
        return searches
    
    def get_domain_history(self, domain: str) -> List[Dict]:
        """Get all searches for a specific domain"""
        domain = domain.lower()
        return [
            search for search in self.history_data["searches"] 
            if search["domain"] == domain
        ]
    
    def get_recent_domains(self, limit: int = 10) -> List[str]:
        """Get list of recently searched domains"""
        recent_searches = self.history_data["searches"][-limit:]
        domains = []
        seen = set()
        
        # Get unique domains in reverse chronological order
        for search in reversed(recent_searches):
            domain = search["domain"]
            if domain not in seen:
                domains.append(domain)
                seen.add(domain)
        
        return domains
    
    def get_statistics(self) -> Dict:
        """Get statistics about search history"""
        searches = self.history_data["searches"]
        
        if not searches:
            return {
                "total_searches": 0,
                "unique_domains": 0,
                "average_subdomains": 0,
                "average_emails": 0,
                "most_recent_search": None
            }
        
        # Calculate statistics
        unique_domains = len(set(search["domain"] for search in searches))
        total_subdomains = sum(search["results"]["subdomains_found"] for search in searches)
        total_emails = sum(search["results"]["emails_found"] for search in searches)
        
        # Find most scanned domain
        domain_counts = {}
        for search in searches:
            domain = search["domain"]
            domain_counts[domain] = domain_counts.get(domain, 0) + 1
        
        most_scanned_domain = max(domain_counts.items(), key=lambda x: x[1]) if domain_counts else None
        
        return {
            "total_searches": len(searches),
            "unique_domains": unique_domains,
            "average_subdomains": round(total_subdomains / len(searches), 1),
            "average_emails": round(total_emails / len(searches), 1),
            "most_recent_search": searches[-1]["timestamp"] if searches else None,
            "most_scanned_domain": {
                "domain": most_scanned_domain[0],
                "count": most_scanned_domain[1]
            } if most_scanned_domain else None
        }
    
    def clear_history(self) -> None:
        """Clear all search history"""
        self.history_data = {
            "version": "1.0",
            "created": datetime.datetime.utcnow().isoformat() + "Z",
            "total_searches": 0,
            "searches": []
        }
        self._save_history()
    
    def export_history(self, export_file: str) -> bool:
        """Export search history to a different file"""
        try:
            export_path = Path(export_file)
            with open(export_path, 'w', encoding='utf-8') as f:
                json.dump(self.history_data, f, indent=2, ensure_ascii=False)
            return True
        except Exception:
            return False
    
    def search_history(self, query: str) -> List[Dict]:
        """Search through history for domains matching query"""
        query = query.lower()
        return [
            search for search in self.history_data["searches"]
            if query in search["domain"] or 
               any(query in collector for collector in search["scan_config"]["collectors_used"])
        ]


def get_default_history_manager() -> SearchHistory:
    """Get the default search history manager instance"""
    return SearchHistory("search_history.json")