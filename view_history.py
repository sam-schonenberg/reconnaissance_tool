#!/usr/bin/env python3
"""
Search History Viewer

Simple script to view and manage search history from the command line.
"""

import sys
from pathlib import Path
from datetime import datetime

# Add src directory to path
project_root = Path(__file__).parent
src_path = project_root / "src"
sys.path.insert(0, str(src_path))

try:
    from src.utils.search_history import get_default_history_manager
except ImportError as e:
    print(f"❌ Import Error: {e}")
    print("📁 Make sure you're running from the project root directory")
    sys.exit(1)


def format_timestamp(iso_timestamp):
    """Format ISO timestamp for display"""
    try:
        dt = datetime.fromisoformat(iso_timestamp.replace('Z', '+00:00'))
        return dt.strftime('%Y-%m-%d %H:%M:%S')
    except:
        return iso_timestamp


def print_search_entry(search, index=None):
    """Print a single search entry"""
    prefix = f"{index + 1:2d}. " if index is not None else "    "
    
    print(f"{prefix}🎯 {search['domain']}")
    print(f"    📅 {format_timestamp(search['timestamp'])}")
    print(f"    📊 {search['results']['subdomains_found']} subdomains, "
          f"{search['results']['emails_found']} emails, "
          f"{search['results']['ip_addresses_found']} IPs")
    
    if search['results'].get('security_score'):
        print(f"    🛡️  Security: {search['results']['security_score']}/100 "
              f"({search['results'].get('security_grade', 'N/A')})")
    
    print(f"    ⏱️  Duration: {search.get('duration_seconds', 0):.1f}s")
    print(f"    📁 {search['output']['directory']}")
    print()


def main():
    """Main function"""
    print("🔍 Passive Reconnaissance Tool - Search History")
    print("=" * 50)
    
    history_manager = get_default_history_manager()
    
    if len(sys.argv) > 1:
        command = sys.argv[1].lower()
        
        if command == "stats":
            # Show statistics
            stats = history_manager.get_statistics()
            print("📈 Search Statistics:")
            print(f"   Total searches: {stats['total_searches']}")
            print(f"   Unique domains: {stats['unique_domains']}")
            print(f"   Average subdomains per scan: {stats['average_subdomains']}")
            print(f"   Average emails per scan: {stats['average_emails']}")
            
            if stats['most_recent_search']:
                print(f"   Most recent: {format_timestamp(stats['most_recent_search'])}")
            
            if stats['most_scanned_domain']:
                domain_info = stats['most_scanned_domain']
                print(f"   Most scanned: {domain_info['domain']} ({domain_info['count']} times)")
        
        elif command == "domain":
            # Show history for specific domain
            if len(sys.argv) < 3:
                print("❌ Usage: python view_history.py domain <domain_name>")
                sys.exit(1)
            
            domain = sys.argv[2]
            domain_history = history_manager.get_domain_history(domain)
            
            if not domain_history:
                print(f"📭 No search history found for domain: {domain}")
                return
            
            print(f"📋 Search history for {domain} ({len(domain_history)} searches):")
            for i, search in enumerate(domain_history):
                print_search_entry(search, i)
        
        elif command == "search":
            # Search through history
            if len(sys.argv) < 3:
                print("❌ Usage: python view_history.py search <query>")
                sys.exit(1)
            
            query = sys.argv[2]
            results = history_manager.search_history(query)
            
            if not results:
                print(f"📭 No search results found for: {query}")
                return
            
            print(f"🔍 Search results for '{query}' ({len(results)} matches):")
            for i, search in enumerate(results):
                print_search_entry(search, i)
        
        elif command == "clear":
            # Clear history
            confirm = input("⚠️  Are you sure you want to clear all search history? (y/N): ")
            if confirm.lower() in ['y', 'yes']:
                history_manager.clear_history()
                print("✅ Search history cleared")
            else:
                print("❌ Operation cancelled")
        
        elif command == "export":
            # Export history
            filename = sys.argv[2] if len(sys.argv) > 2 else "exported_history.json"
            if history_manager.export_history(filename):
                print(f"✅ History exported to: {filename}")
            else:
                print(f"❌ Failed to export history to: {filename}")
        
        elif command == "help":
            print_help()
        
        else:
            print(f"❌ Unknown command: {command}")
            print_help()
    
    else:
        # Default: show recent history
        history = history_manager.get_search_history(10)
        
        if not history:
            print("📭 No search history found")
            print("💡 Run some reconnaissance scans to build up history!")
            return
        
        print(f"📚 Recent search history ({len(history)} entries):")
        print()
        
        for i, search in enumerate(reversed(history)):
            print_search_entry(search, i)
        
        print("💡 Use 'python view_history.py help' for more options")


def print_help():
    """Print help information"""
    print("""
📖 Search History Commands:

python view_history.py                    # Show recent history
python view_history.py stats              # Show statistics
python view_history.py recent [limit]     # Show recent domains
python view_history.py domain <domain>    # Show history for domain
python view_history.py search <query>     # Search through history
python view_history.py clear              # Clear all history
python view_history.py export [filename]  # Export history to file
python view_history.py help               # Show this help

Examples:
python view_history.py domain example.com
python view_history.py search "google"
python view_history.py recent 5
python view_history.py export backup.json
    """)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n👋 Goodbye!")
    except Exception as e:
        print(f"❌ Error: {e}")
        sys.exit(1)