# 🔍 Passive Reconnaissance Tool

A comprehensive, non-intrusive passive information gathering tool for domain reconnaissance and security analysis.

## 📋 Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Installation](#installation)
- [Configuration](#configuration)
- [Usage](#usage)
- [Output](#output)
- [API Keys](#api-keys)
- [Examples](#examples)
- [Troubleshooting](#troubleshooting)
- [Legal Disclaimer](#legal-disclaimer)

## 🎯 Overview

The Passive Reconnaissance Tool is designed for security researchers, penetration testers, and system administrators to gather publicly available information about domains and websites. It performs **passive reconnaissance only** - collecting data from public sources without directly interacting with the target in ways that could be detected or considered intrusive.

### What is Passive Reconnaissance?

Passive reconnaissance involves gathering information about a target using publicly available sources without directly engaging with the target system. This includes:

- Public DNS records
- SSL/TLS certificates
- WHOIS registration data
- Certificate transparency logs
- Search engine data
- Public security databases

### Use Cases

- **Security Auditing**: Identify exposed services and potential security issues
- **Bug Bounty Hunting**: Discover subdomains and assets for security research
- **Network Mapping**: Understand infrastructure and technology stack
- **Compliance Checking**: Verify security headers and configurations
- **Competitive Analysis**: Research competitor technology choices
- **Domain Monitoring**: Track changes to your own domains

## ✨ Features

### Data Collection

- **WHOIS Information**: Registration details, contacts, dates, registrar
- **DNS Records**: A, AAAA, MX, NS, TXT, CNAME, SOA, CAA, SRV records
- **SSL/TLS Certificates**: Certificate details, SANs, chain analysis
- **HTTP Analysis**: Security headers, response analysis, endpoint discovery
- **Subdomain Discovery**: DNS brute-force, certificate transparency logs
- **Technology Detection**: Web servers, frameworks, CMS, libraries
- **Port Scanning**: Common port identification and service detection
- **External APIs**: Integration with VirusTotal, Shodan, SecurityTrails, and more

### Security Analysis

- **SSL/TLS Security**: Certificate validation, key strength, protocol versions
- **DNS Security**: SPF, DKIM, DMARC, DNSSEC configuration
- **HTTP Security**: Security header analysis and recommendations
- **Port Security**: Identification of risky exposed services
- **Overall Scoring**: Comprehensive security scoring (0-100) with letter grades

### Content Analysis

- **Technology Stack**: Complete technology inventory
- **SEO Analysis**: Meta tags, titles, descriptions
- **Content Structure**: Robots.txt, sitemap.xml, accessibility
- **Social Media**: Integration detection and presence analysis

### Reporting

- **Text Reports**: Human-readable comprehensive reports
- **CSV Reports**: Structured data for analysis and processing
- **JSON Reports**: Machine-readable format for automation
- **Search History**: Track all reconnaissance scans

## 🚀 Installation

### Prerequisites

- Python 3.8 or higher
- pip (Python package manager)

### Step 1: Clone or Download

```bash
# Clone the repository (if using git)
git clone <repository-url>
cd reconnaissance_tool

# Or download and extract the ZIP file
```

### Step 2: Install Dependencies

```bash
pip install -r requirements.txt
```

Required packages:
- `requests` - HTTP requests
- `python-whois` - WHOIS lookups
- `dnspython` - DNS queries
- `cryptography` - Certificate analysis
- `builtwith` - Technology detection
- `python-dotenv` - Environment configuration
- `colorama` - Terminal colors

### Step 3: Verify Installation

```bash
python path_setup.py
```

This will check your project structure and verify imports.

## ⚙️ Configuration

### Creating the .env File

The tool uses a `.env` file for configuration and API keys.

**Option 1: Copy the template**

```bash
cp .env.example .env
```

**Option 2: Create manually**

Create a file named `.env` in the project root directory with the following content:

```env
# =============================================================================
# API KEYS (Optional - Free tiers available)
# =============================================================================

# VirusTotal API (Free tier: 500 requests/day)
# Get from: https://www.virustotal.com/gui/my-apikey
VIRUSTOTAL_API_KEY=

# Shodan API (Free tier: 100 queries/month)
# Get from: https://account.shodan.io/
SHODAN_API_KEY=

# SecurityTrails API (Free tier: 50 queries/month)
# Get from: https://securitytrails.com/corp/api
SECURITYTRAILS_API_KEY=

# URLScan.io API (Free tier: 1000 scans/month)
# Get from: https://urlscan.io/user/signup/
URLSCAN_API_KEY=

# Censys API (Free tier: 250 queries/month)
# Get from: https://search.censys.io/account/api
CENSYS_API_KEY=

# Hunter.io API (Free tier: 25 searches/month)
# Get from: https://hunter.io/api
HUNTER_API_KEY=

# =============================================================================
# CONFIGURATION OPTIONS
# =============================================================================

# Network timeout in seconds (default: 10)
TIMEOUT=10

# Maximum concurrent workers (default: 20)
MAX_WORKERS=20

# Enable verbose logging (true/false, default: false)
VERBOSE=false
```

### Basic Usage (Without API Keys)

The tool works without any API keys! It will perform:
- WHOIS lookups
- DNS analysis
- Certificate inspection
- HTTP analysis
- Subdomain discovery (limited)
- Technology detection
- Port scanning

**To skip API calls entirely:**

```bash
python main.py example.com --skip-apis
```

### Enhanced Usage (With API Keys)

For comprehensive reconnaissance, add API keys to your `.env` file. Each API provides additional data:

- **VirusTotal**: Domain reputation, malware analysis
- **Shodan**: Infrastructure scanning, vulnerabilities
- **SecurityTrails**: Historical DNS, subdomain discovery
- **URLScan.io**: Website analysis, screenshots
- **Censys**: Certificate data, host information
- **Hunter.io**: Email discovery and validation

## 📖 Usage

### Command Line Interface

**Basic scan:**
```bash
python main.py example.com
```

**Quick scan (faster, less comprehensive):**
```bash
python main.py example.com --quick
```

**Skip external APIs:**
```bash
python main.py example.com --skip-apis
```

**Verbose output:**
```bash
python main.py example.com --verbose
```

**Custom output directory:**
```bash
python main.py example.com --output /path/to/output
```

**Adjust timeouts and workers:**
```bash
python main.py example.com --timeout 15 --max-workers 30
```

**Combine options:**
```bash
python main.py example.com --verbose --skip-apis --quick
```

### Graphical User Interface

Launch the GUI for an easier experience:

**Windows:**
```bash
launch.bat
```

**Any platform:**
```bash
python gui.py
```

The GUI provides:
- Visual domain input with validation
- Checkbox selection for collectors and analyzers
- Output format selection
- Real-time progress tracking
- One-click access to results

### View Search History

View past reconnaissance scans:

```bash
# Show recent history
python view_history.py

# Show statistics
python view_history.py stats

# Search for specific domain
python view_history.py domain example.com

# Search history
python view_history.py search "keyword"

# Export history
python view_history.py export backup.json

# Clear history
python view_history.py clear
```

## 📊 Output

### Output Structure

Each scan creates a timestamped directory:

```
output/
└── example.com_20250929_123456/
    ├── comprehensive_report.txt    # Human-readable report
    ├── data_summary.csv            # Main data in CSV format
    ├── subdomains.csv              # Discovered subdomains
    ├── email_addresses.csv         # Found email addresses
    ├── port_scan_results.csv       # Open ports and services
    ├── summary.json                # Key findings in JSON
    ├── comprehensive_data.json     # Complete data in JSON
    ├── whois_data.json             # Individual component data
    ├── dns_data.json
    ├── cert_data.json
    ├── http_data.json
    ├── tech_data.json
    └── raw_responses/              # Raw API responses (debug)
        ├── whois.json
        ├── dns.json
        └── ...
```

### Report Formats

**Text Report** (`comprehensive_report.txt`)
- Executive summary
- Detailed findings by category
- Security analysis
- Recommendations
- Easy to read and share

**CSV Reports** (`.csv` files)
- Structured data for spreadsheets
- Easy to filter and analyze
- Import into databases
- Create visualizations

**JSON Reports** (`.json` files)
- Machine-readable format
- Programmatic processing
- Integration with other tools
- Complete data preservation

## 🔑 API Keys

### Why Use API Keys?

While the tool works without API keys, adding them provides:

- **More subdomains** from SecurityTrails historical data
- **Reputation data** from VirusTotal
- **Infrastructure info** from Shodan
- **Email addresses** from Hunter.io
- **Certificate data** from Censys
- **Website analysis** from URLScan.io

### How to Get API Keys

All services offer **free tiers** - no credit card required!

#### 1. VirusTotal (500 requests/day)

1. Visit https://www.virustotal.com/gui/my-apikey
2. Sign up for a free account
3. Copy your API key
4. Add to `.env`: `VIRUSTOTAL_API_KEY=your_key_here`

#### 2. Shodan (100 queries/month)

1. Visit https://account.shodan.io/
2. Create a free account
3. Find your API key in account settings
4. Add to `.env`: `SHODAN_API_KEY=your_key_here`

#### 3. SecurityTrails (50 queries/month)

1. Visit https://securitytrails.com/corp/api
2. Sign up for free account
3. Generate API key
4. Add to `.env`: `SECURITYTRAILS_API_KEY=your_key_here`

#### 4. URLScan.io (1000 scans/month)

1. Visit https://urlscan.io/user/signup/
2. Create free account
3. Get API key from account page
4. Add to `.env`: `URLSCAN_API_KEY=your_key_here`

#### 5. Censys (250 queries/month)

1. Visit https://search.censys.io/account/api
2. Create free account
3. Copy API key (individual users use single key)
4. Add to `.env`: `CENSYS_API_KEY=your_key_here`

#### 6. Hunter.io (25 searches/month)

1. Visit https://hunter.io/api
2. Sign up for free
3. Get API key from dashboard
4. Add to `.env`: `HUNTER_API_KEY=your_key_here`

### Checking API Status

In the GUI: Click "Check API Keys" button

In CLI: The tool will display configured APIs at scan start

## 💡 Examples

### Example 1: Quick Security Audit

```bash
python main.py example.com --verbose
```

Output includes:
- Security score and grade
- Missing security headers
- SSL/TLS configuration issues
- DNS security status
- Exposed services

### Example 2: Subdomain Discovery

```bash
python main.py example.com
```

Check `subdomains.csv` for all discovered subdomains from:
- DNS brute-forcing
- Certificate transparency logs
- Certificate SANs
- DNS records

### Example 3: Technology Stack Analysis

```bash
python main.py example.com
```

Check the text report "TECHNOLOGY STACK" section for:
- Web servers (Apache, Nginx, IIS)
- Programming languages (PHP, Python, Node.js)
- CMS (WordPress, Drupal, Joomla)
- JavaScript libraries (jQuery, React, Angular)
- Analytics (Google Analytics, etc.)

### Example 4: Contact Information

```bash
python main.py example.com
```

Discovered emails saved in:
- Text report "CONTACT INFORMATION" section
- `email_addresses.csv`
- `comprehensive_data.json`

### Example 5: Monitoring Your Own Domain

```bash
# Scan your domain
python main.py yourdomain.com

# Check security score
# Review missing security headers
# Verify SPF/DKIM/DMARC configuration
# Check for exposed services
```

## 🔧 Troubleshooting

### Common Issues

**"Module not found" errors:**
```bash
pip install -r requirements.txt
python path_setup.py
```

**"Invalid domain format" error:**
- Use domain only: `example.com` (not `https://example.com`)
- No paths or trailing slashes

**Slow scans:**
- Use `--quick` flag for faster scans
- Use `--skip-apis` to skip external API calls
- Reduce `--max-workers` if network is slow

**API rate limits:**
- Free tiers have daily/monthly limits
- Tool will skip failed API calls
- Consider upgrading APIs for heavy use

**Port scanning fails:**
- Some networks block outbound connections
- Try `--quick` to skip port scanning
- Port scanning is slower and optional

**GUI won't launch:**
```bash
pip install tk
# Or on Linux:
sudo apt-get install python3-tk
```

### Debug Mode

For detailed error information:

```bash
python main.py example.com --verbose
```

Or check the debug test:

```bash
python debug_test.py
```

### Getting Help

1. Check `comprehensive_report.txt` for scan results
2. Review error messages in terminal output
3. Try with `--verbose` flag for more details
4. Check `search_history.json` for past scan issues

## ⚖️ Legal Disclaimer

**IMPORTANT: Read this carefully before using this tool.**

### Intended Use

This tool is designed for:
- ✅ Security research on systems you own or have permission to test
- ✅ Bug bounty programs with proper authorization
- ✅ Educational purposes and learning
- ✅ Gathering public information about your own domains
- ✅ Legitimate security auditing with authorization

### Restrictions

- ❌ Do NOT use on systems without authorization
- ❌ Do NOT use for malicious purposes
- ❌ Do NOT violate terms of service of any platform
- ❌ Do NOT use for harassment or stalking
- ❌ Do NOT bypass security controls

### Passive Reconnaissance

This tool performs **passive reconnaissance only**:
- Queries public databases and records
- Does NOT exploit vulnerabilities
- Does NOT perform active attacks
- Does NOT bypass authentication

However, even passive reconnaissance may:
- Violate terms of service of some platforms
- Require authorization in some jurisdictions
- Be considered reconnaissance in legal contexts

### Your Responsibility

**YOU are responsible for:**
- Ensuring you have authorization before scanning any target
- Complying with all applicable laws and regulations
- Respecting terms of service of all platforms used
- Using the tool ethically and responsibly

### No Warranty

This tool is provided "AS IS" without warranty of any kind. The authors are not responsible for any misuse or damage caused by this tool.

### Fair Use

When using external APIs (VirusTotal, Shodan, etc.):
- Respect rate limits
- Follow their terms of service
- Use free tiers appropriately
- Consider paid plans for commercial use

**By using this tool, you agree to use it responsibly and legally.**

---

## 📝 License

This project is for educational and authorized security testing purposes only.

## 🤝 Contributing

Contributions are welcome! Please ensure any contributions:
- Maintain the passive reconnaissance nature
- Include appropriate documentation
- Follow ethical guidelines
- Respect legal boundaries

## 📧 Contact

For questions about legitimate security research or authorized testing, please consult with appropriate legal counsel and obtain proper authorization before conducting any reconnaissance activities.

---

**Remember: Always get permission before testing any system you don't own!**