#!/usr/bin/env python3
"""
Passive Reconnaissance Tool - Main Entry Point

A comprehensive, non-intrusive passive information gathering tool for domain reconnaissance.

Features:
- WHOIS information gathering
- Comprehensive DNS record analysis  
- SSL/TLS certificate analysis
- HTTP security header analysis
- Technology stack detection
- Subdomain discovery
- Port scanning (common ports)
- Social media presence detection
- Email address harvesting
- Historical data analysis
- Integration with security APIs

Usage:
    python main.py <domain> [options]

Examples:
    python main.py example.com
    python main.py example.com --verbose
    python main.py example.com --output custom_output --quick
    python main.py example.com --skip-apis
"""

import sys
import os
import argparse
import signal
from pathlib import Path

# Add src directory to Python path
project_root = Path(__file__).parent
src_path = project_root / "src"
config_path = project_root / "config"

# Add paths to sys.path
sys.path.insert(0, str(src_path))
sys.path.insert(0, str(config_path))
sys.path.insert(0, str(project_root))

# Now import our modules
try:
    from src.core.recon_engine import ReconEngine
    from src.core.domain_validator import DomainValidator
    from src.utils.logger import setup_logger
    from config.settings import load_config
except ImportError as e:
    print(f"❌ Import Error: {e}")
    print("📁 Make sure you're running from the project root directory")
    print("📦 Install dependencies: pip install -r requirements.txt")
    sys.exit(1)


def signal_handler(signum, frame):
    """Handle Ctrl+C gracefully"""
    print("\n\n[!] Reconnaissance interrupted by user")
    print("[*] Cleaning up and exiting...")
    sys.exit(0)


def parse_arguments():
    """Parse and validate command line arguments"""
    parser = argparse.ArgumentParser(
        description="Passive Reconnaissance Tool for Domain Analysis",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py example.com
  python main.py example.com --verbose
  python main.py example.com --output /custom/path --quick
  python main.py example.com --skip-apis --verbose
  
API Keys:
  Set API keys in .env file for enhanced functionality:
  - VIRUSTOTAL_API_KEY (500 req/day free)
  - SHODAN_API_KEY (100 queries/month free)  
  - SECURITYTRAILS_API_KEY (50 queries/month free)
  - URLSCAN_API_KEY (1000 scans/month free)
  - CENSYS_API_ID & CENSYS_API_SECRET (250 queries/month free)
  - HUNTER_API_KEY (25 searches/month free)

Output:
  Reports are generated in output/[domain]_[timestamp]/ containing:
  - comprehensive_report.txt (human-readable)
  - data_summary.csv (structured data)
  - subdomains.csv (discovered subdomains)
  - summary.json (key findings)
  - raw_responses/ (debug data)
        """
    )
    
    # Required arguments
    parser.add_argument(
        "domain",
        help="Target domain to analyze (e.g., example.com)"
    )
    
    # Optional arguments
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose output and debug logging"
    )
    
    parser.add_argument(
        "-o", "--output",
        type=str,
        metavar="DIR",
        help="Custom output directory (default: output/)"
    )
    
    parser.add_argument(
        "--skip-apis",
        action="store_true",
        help="Skip external API calls (faster but less comprehensive)"
    )
    
    parser.add_argument(
        "--quick",
        action="store_true", 
        help="Quick scan mode (skip time-intensive operations)"
    )
    
    parser.add_argument(
        "--timeout",
        type=int,
        metavar="SECONDS",
        default=10,
        help="Network timeout in seconds (default: 10)"
    )
    
    parser.add_argument(
        "--max-workers",
        type=int,
        metavar="COUNT", 
        default=20,
        help="Maximum concurrent workers (default: 20)"
    )
    
    parser.add_argument(
        "--version",
        action="version",
        version="Passive Reconnaissance Tool v1.0.0"
    )
    
    args = parser.parse_args()
    
    # Validate domain format
    if not DomainValidator.is_valid_domain(args.domain):
        parser.error(f"Invalid domain format: {args.domain}")
    
    return args


def check_dependencies():
    """Check if required dependencies are installed"""
    required_modules = [
        'requests', 'python-whois', 'dnspython', 'cryptography', 
        'builtwith', 'python-dotenv', 'colorama'
    ]
    
    missing_modules = []
    
    for module in required_modules:
        try:
            if module == 'python-whois':
                import whois
            elif module == 'python-dotenv':
                import dotenv
            else:
                __import__(module.replace('-', '_'))
        except ImportError:
            missing_modules.append(module)
    
    if missing_modules:
        print("❌ Missing required dependencies:")
        for module in missing_modules:
            print(f"   • {module}")
        print("\n💡 Install missing dependencies with:")
        print(f"   pip install {' '.join(missing_modules)}")
        print("\n   Or install all requirements with:")
        print("   pip install -r requirements.txt")
        sys.exit(1)


def print_banner():
    """Print tool banner"""
    banner = """
╔══════════════════════════════════════════════════════════════════════════════╗
║                    PASSIVE RECONNAISSANCE TOOL v1.0.0                       ║
║                                                                              ║
║  Comprehensive, non-intrusive passive information gathering for domains     ║
║                                                                              ║
║  Features: WHOIS • DNS • SSL/TLS • HTTP • Subdomains • Ports • APIs         ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""
    print(banner)


def check_api_keys(config):
    """Check and report API key status"""
    api_keys = {
        'VirusTotal': config.get('VIRUSTOTAL_API_KEY'),
        'Shodan': config.get('SHODAN_API_KEY'), 
        'SecurityTrails': config.get('SECURITYTRAILS_API_KEY'),
        'URLScan.io': config.get('URLSCAN_API_KEY'),
        'Censys': config.get('CENSYS_API_KEY'),  # Updated for individual users
        'Hunter.io': config.get('HUNTER_API_KEY')
    }
    
    configured_apis = [name for name, key in api_keys.items() if key]
    
    if configured_apis:
        print(f"🔑 API Keys configured: {', '.join(configured_apis)}")
    else:
        print("⚠️  No API keys configured (basic reconnaissance only)")
        print("   Add API keys to .env file for enhanced functionality")
    
    return len(configured_apis)


def display_pre_scan_info(args, config):
    """Display information before starting scan"""
    print(f"🎯 Target Domain: {args.domain}")
    
    scan_mode = []
    if args.quick:
        scan_mode.append("Quick")
    if args.skip_apis:
        scan_mode.append("No APIs")
    if args.verbose:
        scan_mode.append("Verbose")
    
    if scan_mode:
        print(f"⚙️  Scan Mode: {' + '.join(scan_mode)}")
    
    api_count = check_api_keys(config)
    
    print(f"⏱️  Timeout: {config.get('TIMEOUT', 10)}s")
    print(f"🔄 Max Workers: {config.get('MAX_WORKERS', 20)}")
    
    if args.output:
        print(f"📁 Custom Output: {args.output}")
    
    print("─" * 80)


def main():
    """Main execution function"""
    # Set up signal handler for graceful exit
    signal.signal(signal.SIGINT, signal_handler)
    
    try:
        # Parse command line arguments
        args = parse_arguments()
        
        # Print banner
        print_banner()
        
        # Check dependencies
        check_dependencies()
        
        # Load configuration
        config = load_config()
        
        # Override config with command line arguments
        if args.verbose:
            config['VERBOSE'] = True
        if args.output:
            config['OUTPUT_DIR'] = args.output
        if args.skip_apis:
            config['SKIP_APIS'] = True
        if args.quick:
            config['QUICK_SCAN'] = True
        if args.timeout:
            config['TIMEOUT'] = args.timeout
        if args.max_workers:
            config['MAX_WORKERS'] = args.max_workers
        
        # Setup logging
        logger = setup_logger(verbose=config.get('VERBOSE', False))
        
        # Display pre-scan information
        display_pre_scan_info(args, config)
        
        # Initialize and run reconnaissance
        logger.info(f"Starting passive reconnaissance for {args.domain}")
        
        recon_engine = ReconEngine(args.domain, config)
        results = recon_engine.run_reconnaissance()
        
        print("\n" + "=" * 80)
        print("✅ RECONNAISSANCE COMPLETED SUCCESSFULLY!")
        print("=" * 80)
        
        # Display final summary
        recon_engine.display_summary()
        
        print("\n💡 Next Steps:")
        print("   • Review the comprehensive_report.txt for detailed findings")
        print("   • Analyze data_summary.csv for structured data")
        print("   • Check security recommendations in the reports")
        print("   • Verify discovered subdomains and email addresses")
        
        if not config.get('SKIP_APIS') and not any([
            config.get('VIRUSTOTAL_API_KEY'),
            config.get('SHODAN_API_KEY'),
            config.get('SECURITYTRAILS_API_KEY')
        ]):
            print("\n🔑 Consider adding API keys for enhanced reconnaissance:")
            print("   • Edit .env file with your API keys")
            print("   • See --help for API key sources and free tier limits")
        
        logger.info("Reconnaissance completed successfully!")
        
    except KeyboardInterrupt:
        print("\n\n[!] Reconnaissance interrupted by user")
        sys.exit(1)
        
    except Exception as e:
        print(f"\n❌ Reconnaissance failed: {e}")
        
        if args.verbose:
            import traceback
            print("\n🐛 Debug Information:")
            traceback.print_exc()
        else:
            print("   Use --verbose flag for detailed error information")
        
        sys.exit(1)


if __name__ == "__main__":
    main()