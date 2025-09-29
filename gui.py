#!/usr/bin/env python3
"""
Passive Reconnaissance Tool - GUI Interface

Tkinter-based graphical user interface for the passive reconnaissance tool.
Provides an easy-to-use interface for domain analysis with configurable options.
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import threading
import queue
import sys
import os
from pathlib import Path
import datetime
import webbrowser

# Add src directory to Python path
project_root = Path(__file__).parent
src_path = project_root / "src"
config_path = project_root / "config"

# Add paths to sys.path
sys.path.insert(0, str(src_path))
sys.path.insert(0, str(config_path))
sys.path.insert(0, str(project_root))

# Import our modules with proper error handling
try:
    from src.core.recon_engine import ReconEngine
    from src.core.domain_validator import DomainValidator
    from config.settings import load_config
except ImportError as e:
    print(f"❌ Import Error: {e}")
    print("📁 Make sure you're running from the project root directory")
    print("📦 Install dependencies: pip install -r requirements.txt")
    
    # Show error in GUI if tkinter is available
    try:
        root = tk.Tk()
        root.withdraw()  # Hide main window
        messagebox.showerror("Import Error", 
                           f"Could not import required modules:\n\n{e}\n\n"
                           "Make sure you're in the project root directory and "
                           "have installed all dependencies:\n\n"
                           "pip install -r requirements.txt")
        root.destroy()
    except:
        pass
    
    sys.exit(1)


class ReconGUI:
    def __init__(self, root):
        self.root = root
        self.setup_window()
        self.setup_variables()
        self.setup_ui()
        self.setup_queue()
        
        # Reconnaissance engine
        self.recon_engine = None
        self.current_thread = None
        self.output_dir = None
        
    def setup_window(self):
        """Configure the main window"""
        self.root.title("Passive Reconnaissance Tool v1.0.0")
        self.root.geometry("800x700")
        self.root.minsize(700, 600)
        
        # Center window on screen
        self.root.update_idletasks()
        x = (self.root.winfo_screenwidth() // 2) - (800 // 2)
        y = (self.root.winfo_screenheight() // 2) - (700 // 2)
        self.root.geometry(f"800x700+{x}+{y}")
        
        # Configure style
        style = ttk.Style()
        style.theme_use('clam')
        
    def setup_variables(self):
        """Initialize tkinter variables"""
        # Domain input
        self.domain_var = tk.StringVar()
        
        # Scan options
        self.collectors = {
            'whois': tk.BooleanVar(value=True),
            'dns': tk.BooleanVar(value=True),
            'cert': tk.BooleanVar(value=True),
            'http': tk.BooleanVar(value=True),
            'subdomain': tk.BooleanVar(value=True),
            'tech': tk.BooleanVar(value=True),
            'port': tk.BooleanVar(value=False),  # Default off (slower)
            'api': tk.BooleanVar(value=True)
        }
        
        # Analysis options
        self.analyzers = {
            'security': tk.BooleanVar(value=True),
            'content': tk.BooleanVar(value=True),
            'social': tk.BooleanVar(value=True)
        }
        
        # Output options
        self.output_formats = {
            'text': tk.BooleanVar(value=True),
            'csv': tk.BooleanVar(value=True),
            'json': tk.BooleanVar(value=True)
        }
        
        # General options
        self.verbose_var = tk.BooleanVar(value=False)
        self.quick_scan_var = tk.BooleanVar(value=False)
        self.skip_apis_var = tk.BooleanVar(value=False)
        self.custom_output_var = tk.BooleanVar(value=False)
        self.output_path_var = tk.StringVar(value="")
        
        # Advanced options
        self.timeout_var = tk.IntVar(value=10)
        self.max_workers_var = tk.IntVar(value=20)
        
    def setup_ui(self):
        """Create the user interface"""
        # Main container with padding
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Configure grid weights
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(1, weight=1)
        
        # Title
        title_label = ttk.Label(main_frame, text="🔍 Passive Reconnaissance Tool", 
                               font=("Arial", 16, "bold"))
        title_label.grid(row=0, column=0, columnspan=2, pady=(0, 20))
        
        # Domain input section
        self.create_domain_section(main_frame, row=1)
        
        # Options notebook (tabs)
        self.create_options_notebook(main_frame, row=2)
        
        # Control buttons
        self.create_control_buttons(main_frame, row=3)
        
        # Progress and status
        self.create_progress_section(main_frame, row=4)
        
        # Results area
        self.create_results_section(main_frame, row=5)
        
    def create_domain_section(self, parent, row):
        """Create domain input section"""
        domain_frame = ttk.LabelFrame(parent, text="Target Domain", padding="10")
        domain_frame.grid(row=row, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))
        domain_frame.columnconfigure(1, weight=1)
        
        ttk.Label(domain_frame, text="Domain:").grid(row=0, column=0, padx=(0, 10))
        
        domain_entry = ttk.Entry(domain_frame, textvariable=self.domain_var, font=("Arial", 11))
        domain_entry.grid(row=0, column=1, sticky=(tk.W, tk.E), padx=(0, 10))
        
        # Validate button
        validate_btn = ttk.Button(domain_frame, text="Validate", 
                                 command=self.validate_domain, width=10)
        validate_btn.grid(row=0, column=2)
        
        # Example label
        example_label = ttk.Label(domain_frame, text="Example: example.com (no http://)", 
                                 foreground="gray")
        example_label.grid(row=1, column=0, columnspan=3, sticky=tk.W, pady=(5, 0))
        
    def create_options_notebook(self, parent, row):
        """Create options notebook with tabs"""
        notebook = ttk.Notebook(parent)
        notebook.grid(row=row, column=0, columnspan=2, sticky=(tk.W, tk.E, tk.N, tk.S), pady=(0, 10))
        
        # Data Collection tab
        collection_frame = ttk.Frame(notebook, padding="10")
        notebook.add(collection_frame, text="Data Collection")
        self.create_collection_options(collection_frame)
        
        # Analysis tab
        analysis_frame = ttk.Frame(notebook, padding="10")
        notebook.add(analysis_frame, text="Analysis")
        self.create_analysis_options(analysis_frame)
        
        # Output tab
        output_frame = ttk.Frame(notebook, padding="10")
        notebook.add(output_frame, text="Output")
        self.create_output_options(output_frame)
        
        # Advanced tab
        advanced_frame = ttk.Frame(notebook, padding="10")
        notebook.add(advanced_frame, text="Advanced")
        self.create_advanced_options(advanced_frame)
        
    def create_collection_options(self, parent):
        """Create data collection options"""
        # Collectors section
        collectors_frame = ttk.LabelFrame(parent, text="Data Collectors", padding="10")
        collectors_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N), padx=(0, 10))
        
        collector_descriptions = {
            'whois': "WHOIS Information (registration, contacts, dates)",
            'dns': "DNS Records (A, MX, TXT, SPF, DMARC, etc.)",
            'cert': "SSL/TLS Certificates (validity, SANs, transparency)",
            'http': "HTTP Analysis (headers, security, endpoints)",
            'subdomain': "Subdomain Discovery (DNS brute-force, cert logs)",
            'tech': "Technology Detection (CMS, frameworks, libraries)",
            'port': "Port Scanning (common ports, services) - Slower",
            'api': "External APIs (VirusTotal, Shodan, etc.)"
        }
        
        for i, (key, description) in enumerate(collector_descriptions.items()):
            cb = ttk.Checkbutton(collectors_frame, text=description, 
                               variable=self.collectors[key])
            cb.grid(row=i, column=0, sticky=tk.W, pady=2)
        
        # Quick actions
        actions_frame = ttk.LabelFrame(parent, text="Quick Actions", padding="10")
        actions_frame.grid(row=0, column=1, sticky=(tk.W, tk.E, tk.N))
        
        ttk.Button(actions_frame, text="Select All", 
                  command=self.select_all_collectors).grid(row=0, column=0, padx=5, pady=2)
        ttk.Button(actions_frame, text="Select None", 
                  command=self.select_none_collectors).grid(row=1, column=0, padx=5, pady=2)
        ttk.Button(actions_frame, text="Basic Scan", 
                  command=self.select_basic_collectors).grid(row=2, column=0, padx=5, pady=2)
        ttk.Button(actions_frame, text="Full Scan", 
                  command=self.select_full_collectors).grid(row=3, column=0, padx=5, pady=2)
        
    def create_analysis_options(self, parent):
        """Create analysis options"""
        analysis_frame = ttk.LabelFrame(parent, text="Analysis Modules", padding="10")
        analysis_frame.grid(row=0, column=0, columnspan=2, sticky=(tk.W, tk.E))
        
        analysis_descriptions = {
            'security': "Security Analysis (SSL, DNS, headers, vulnerabilities)",
            'content': "Content Analysis (SEO, metadata, technology summary)",
            'social': "Social Media Analysis (presence, integration)"
        }
        
        for i, (key, description) in enumerate(analysis_descriptions.items()):
            cb = ttk.Checkbutton(analysis_frame, text=description, 
                               variable=self.analyzers[key])
            cb.grid(row=i, column=0, sticky=tk.W, pady=5)
            
    def create_output_options(self, parent):
        """Create output format options"""
        # Output formats
        formats_frame = ttk.LabelFrame(parent, text="Output Formats", padding="10")
        formats_frame.grid(row=0, column=0, sticky=(tk.W, tk.E), padx=(0, 10))
        
        format_descriptions = {
            'text': "Text Report (comprehensive_report.txt)",
            'csv': "CSV Data (data_summary.csv, subdomains.csv)",
            'json': "JSON Data (summary.json, comprehensive_data.json)"
        }
        
        for i, (key, description) in enumerate(format_descriptions.items()):
            cb = ttk.Checkbutton(formats_frame, text=description, 
                               variable=self.output_formats[key])
            cb.grid(row=i, column=0, sticky=tk.W, pady=2)
        
        # Output directory
        output_frame = ttk.LabelFrame(parent, text="Output Directory", padding="10")
        output_frame.grid(row=0, column=1, sticky=(tk.W, tk.E))
        output_frame.columnconfigure(1, weight=1)
        
        ttk.Checkbutton(output_frame, text="Custom output directory", 
                       variable=self.custom_output_var,
                       command=self.toggle_custom_output).grid(row=0, column=0, columnspan=3, sticky=tk.W)
        
        ttk.Label(output_frame, text="Path:").grid(row=1, column=0, padx=(0, 5), pady=(5, 0))
        
        self.output_entry = ttk.Entry(output_frame, textvariable=self.output_path_var, 
                                     state="disabled")
        self.output_entry.grid(row=1, column=1, sticky=(tk.W, tk.E), padx=(0, 5), pady=(5, 0))
        
        self.browse_btn = ttk.Button(output_frame, text="Browse", 
                                    command=self.browse_output_dir, 
                                    state="disabled")
        self.browse_btn.grid(row=1, column=2, pady=(5, 0))
        
    def create_advanced_options(self, parent):
        """Create advanced options"""
        # General options
        general_frame = ttk.LabelFrame(parent, text="General Options", padding="10")
        general_frame.grid(row=0, column=0, sticky=(tk.W, tk.E), padx=(0, 10))
        
        ttk.Checkbutton(general_frame, text="Verbose output (detailed logging)", 
                       variable=self.verbose_var).grid(row=0, column=0, sticky=tk.W, pady=2)
        ttk.Checkbutton(general_frame, text="Quick scan (skip time-intensive ops)", 
                       variable=self.quick_scan_var).grid(row=1, column=0, sticky=tk.W, pady=2)
        ttk.Checkbutton(general_frame, text="Skip external APIs (faster)", 
                       variable=self.skip_apis_var).grid(row=2, column=0, sticky=tk.W, pady=2)
        
        # Performance options
        perf_frame = ttk.LabelFrame(parent, text="Performance", padding="10")
        perf_frame.grid(row=0, column=1, sticky=(tk.W, tk.E))
        
        ttk.Label(perf_frame, text="Timeout (seconds):").grid(row=0, column=0, sticky=tk.W)
        timeout_spin = ttk.Spinbox(perf_frame, from_=5, to=60, width=10, 
                                  textvariable=self.timeout_var)
        timeout_spin.grid(row=0, column=1, padx=(10, 0), pady=2)
        
        ttk.Label(perf_frame, text="Max workers:").grid(row=1, column=0, sticky=tk.W)
        workers_spin = ttk.Spinbox(perf_frame, from_=1, to=50, width=10, 
                                  textvariable=self.max_workers_var)
        workers_spin.grid(row=1, column=1, padx=(10, 0), pady=2)
        
        # API status
        api_frame = ttk.LabelFrame(parent, text="API Status", padding="10")
        api_frame.grid(row=1, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(10, 0))
        
        self.api_status_label = ttk.Label(api_frame, text="Loading API status...")
        self.api_status_label.grid(row=0, column=0, sticky=tk.W)
        
        ttk.Button(api_frame, text="Check API Keys", 
                  command=self.check_api_status).grid(row=0, column=1, padx=(10, 0))
        
        # Load initial API status
        self.root.after(100, self.check_api_status)
        
    def create_control_buttons(self, parent, row):
        """Create control buttons"""
        control_frame = ttk.Frame(parent)
        control_frame.grid(row=row, column=0, columnspan=2, pady=(0, 10))
        
        self.start_btn = ttk.Button(control_frame, text="🚀 Start Reconnaissance", 
                                   command=self.start_reconnaissance)
        self.start_btn.grid(row=0, column=0, padx=(0, 10))
        
        self.stop_btn = ttk.Button(control_frame, text="⏹ Stop", 
                                  command=self.stop_reconnaissance, 
                                  state="disabled")
        self.stop_btn.grid(row=0, column=1, padx=(0, 10))
        
        self.clear_btn = ttk.Button(control_frame, text="🗑 Clear Results", 
                                   command=self.clear_results)
        self.clear_btn.grid(row=0, column=2, padx=(0, 10))
        
        self.open_btn = ttk.Button(control_frame, text="📁 Open Output Folder", 
                                  command=self.open_output_folder, 
                                  state="disabled")
        self.open_btn.grid(row=0, column=3)
        
    def create_progress_section(self, parent, row):
        """Create progress and status section"""
        progress_frame = ttk.LabelFrame(parent, text="Progress", padding="10")
        progress_frame.grid(row=row, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))
        progress_frame.columnconfigure(0, weight=1)
        
        self.progress_var = tk.StringVar(value="Ready to start reconnaissance")
        self.status_label = ttk.Label(progress_frame, textvariable=self.progress_var)
        self.status_label.grid(row=0, column=0, sticky=tk.W)
        
        self.progress_bar = ttk.Progressbar(progress_frame, mode='indeterminate')
        self.progress_bar.grid(row=1, column=0, sticky=(tk.W, tk.E), pady=(5, 0))
        
    def create_results_section(self, parent, row):
        """Create results display section"""
        results_frame = ttk.LabelFrame(parent, text="Results", padding="10")
        results_frame.grid(row=row, column=0, columnspan=2, sticky=(tk.W, tk.E, tk.N, tk.S), pady=(0, 10))
        results_frame.columnconfigure(0, weight=1)
        results_frame.rowconfigure(0, weight=1)
        
        # Configure main frame to expand
        parent.rowconfigure(row, weight=1)
        
        self.results_text = scrolledtext.ScrolledText(results_frame, height=15, width=80)
        self.results_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
    def setup_queue(self):
        """Setup queue for thread communication"""
        self.queue = queue.Queue()
        self.check_queue()
        
    def check_queue(self):
        """Check queue for messages from worker thread"""
        try:
            while True:
                message = self.queue.get_nowait()
                self.handle_queue_message(message)
        except queue.Empty:
            pass
        
        self.root.after(100, self.check_queue)
        
    def handle_queue_message(self, message):
        """Handle messages from worker thread"""
        msg_type = message.get('type')
        
        if msg_type == 'status':
            self.progress_var.set(message['text'])
        elif msg_type == 'result':
            self.results_text.insert(tk.END, message['text'] + '\n')
            self.results_text.see(tk.END)
        elif msg_type == 'complete':
            self.reconnaissance_complete(message['output_dir'])
        elif msg_type == 'error':
            self.reconnaissance_error(message['error'])
            
    # Event handlers
    def validate_domain(self):
        """Validate entered domain"""
        domain = self.domain_var.get().strip()
        if not domain:
            messagebox.showwarning("Invalid Domain", "Please enter a domain name.")
            return False
            
        if not DomainValidator.is_valid_domain(domain):
            messagebox.showerror("Invalid Domain", 
                               f"'{domain}' is not a valid domain format.\n\nExample: example.com")
            return False
            
        messagebox.showinfo("Valid Domain", f"'{domain}' is a valid domain format.")
        return True
        
    def check_api_status(self):
        """Check status of API keys"""
        try:
            config = load_config()
            
            api_keys = {
                'VirusTotal': config.get('VIRUSTOTAL_API_KEY'),
                'Shodan': config.get('SHODAN_API_KEY'),
                'SecurityTrails': config.get('SECURITYTRAILS_API_KEY'),
                'URLScan': config.get('URLSCAN_API_KEY'),
                'Censys': config.get('CENSYS_API_KEY'),  # Updated for individual users
                'Hunter': config.get('HUNTER_API_KEY')
            }
            
            configured = [name for name, key in api_keys.items() if key]
            
            if configured:
                status_text = f"✅ APIs configured: {', '.join(configured)}"
            else:
                status_text = "⚠️ No API keys configured (basic scan only)"
                
            self.api_status_label.config(text=status_text)
            
        except Exception as e:
            self.api_status_label.config(text=f"❌ Error checking APIs: {e}")
            
    def toggle_custom_output(self):
        """Toggle custom output directory controls"""
        if self.custom_output_var.get():
            self.output_entry.config(state="normal")
            self.browse_btn.config(state="normal")
        else:
            self.output_entry.config(state="disabled")
            self.browse_btn.config(state="disabled")
            
    def browse_output_dir(self):
        """Browse for output directory"""
        directory = filedialog.askdirectory(title="Select Output Directory")
        if directory:
            self.output_path_var.set(directory)
            
    # Quick selection methods
    def select_all_collectors(self):
        for var in self.collectors.values():
            var.set(True)
            
    def select_none_collectors(self):
        for var in self.collectors.values():
            var.set(False)
            
    def select_basic_collectors(self):
        basic_collectors = ['whois', 'dns', 'cert', 'http']
        for key, var in self.collectors.items():
            var.set(key in basic_collectors)
            
    def select_full_collectors(self):
        self.select_all_collectors()
        
    def start_reconnaissance(self):
        """Start reconnaissance in background thread"""
        # Validate domain
        domain = self.domain_var.get().strip()
        if not domain:
            messagebox.showwarning("Missing Domain", "Please enter a domain name.")
            return
            
        if not DomainValidator.is_valid_domain(domain):
            messagebox.showerror("Invalid Domain", 
                               f"'{domain}' is not a valid domain format.")
            return
            
        # Check if at least one collector is selected
        if not any(var.get() for var in self.collectors.values()):
            messagebox.showwarning("No Collectors", "Please select at least one data collector.")
            return
            
        # Check if at least one output format is selected
        if not any(var.get() for var in self.output_formats.values()):
            messagebox.showwarning("No Output Format", "Please select at least one output format.")
            return
            
        # Update UI state
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.progress_bar.start()
        self.clear_results()
        
        # Start reconnaissance thread
        self.current_thread = threading.Thread(target=self.run_reconnaissance, 
                                             args=(domain,), daemon=True)
        self.current_thread.start()
        
    def run_reconnaissance(self, domain):
        """Run reconnaissance in background thread"""
        try:
            # Build configuration
            config = load_config()
            
            # Apply GUI settings
            config['VERBOSE'] = self.verbose_var.get()
            config['QUICK_SCAN'] = self.quick_scan_var.get()
            config['SKIP_APIS'] = self.skip_apis_var.get()
            config['TIMEOUT'] = self.timeout_var.get()
            config['MAX_WORKERS'] = self.max_workers_var.get()
            
            if self.custom_output_var.get() and self.output_path_var.get():
                config['OUTPUT_DIR'] = self.output_path_var.get()
                
            # Send status update
            self.queue.put({'type': 'status', 'text': f'Starting reconnaissance for {domain}...'})
            self.queue.put({'type': 'result', 'text': f'🎯 Target Domain: {domain}'})
            
            # Initialize reconnaissance engine
            recon_engine = ReconEngine(domain, config)
            self.output_dir = recon_engine.output_dir
            
            # Custom logger to capture output
            class GUILogger:
                def __init__(self, queue_ref):
                    self.queue = queue_ref
                    
                def info(self, message):
                    self.queue.put({'type': 'result', 'text': f'ℹ️ {message}'})
                    
                def warning(self, message):
                    self.queue.put({'type': 'result', 'text': f'⚠️ {message}'})
                    
                def error(self, message):
                    self.queue.put({'type': 'result', 'text': f'❌ {message}'})
                    
            # Replace logger
            recon_engine.logger = GUILogger(self.queue)
            
            # Override enabled collectors based on GUI selection
            enabled_collectors = [name for name, var in self.collectors.items() if var.get()]
            
            # Run selected phases
            if 'whois' in enabled_collectors:
                self.queue.put({'type': 'status', 'text': 'Collecting WHOIS information...'})
                recon_engine.results['whois'] = recon_engine.collectors['whois'].collect()
                recon_engine._extract_common_data('whois', recon_engine.results['whois'])
                
            if 'dns' in enabled_collectors:
                self.queue.put({'type': 'status', 'text': 'Analyzing DNS records...'})
                recon_engine.results['dns'] = recon_engine.collectors['dns'].collect()
                recon_engine._extract_common_data('dns', recon_engine.results['dns'])
                
            if 'cert' in enabled_collectors:
                self.queue.put({'type': 'status', 'text': 'Analyzing SSL/TLS certificates...'})
                recon_engine.results['cert'] = recon_engine.collectors['cert'].collect()
                recon_engine._extract_common_data('cert', recon_engine.results['cert'])
                
            if 'http' in enabled_collectors:
                self.queue.put({'type': 'status', 'text': 'Performing HTTP analysis...'})
                recon_engine.results['http'] = recon_engine.collectors['http'].collect()
                recon_engine._extract_common_data('http', recon_engine.results['http'])
                
            # Update collectors with discovered data
            recon_engine._update_collector_data()
            
            if 'subdomain' in enabled_collectors:
                self.queue.put({'type': 'status', 'text': 'Discovering subdomains...'})
                recon_engine.results['subdomain'] = recon_engine.collectors['subdomain'].collect()
                recon_engine._extract_common_data('subdomain', recon_engine.results['subdomain'])
                
            if 'tech' in enabled_collectors:
                self.queue.put({'type': 'status', 'text': 'Detecting technologies...'})
                recon_engine.results['tech'] = recon_engine.collectors['tech'].collect()
                
            if 'port' in enabled_collectors:
                self.queue.put({'type': 'status', 'text': 'Scanning ports...'})
                recon_engine.results['port'] = recon_engine.collectors['port'].collect()
                
            if 'api' in enabled_collectors and not config.get('SKIP_APIS'):
                self.queue.put({'type': 'status', 'text': 'Querying external APIs...'})
                recon_engine.results['api'] = recon_engine.collectors['api'].collect()
                
            # Run analysis if enabled
            enabled_analyzers = [name for name, var in self.analyzers.items() if var.get()]
            if enabled_analyzers:
                self.queue.put({'type': 'status', 'text': 'Performing analysis...'})
                
                analysis_results = {}
                common_data = {
                    'subdomains': recon_engine.subdomains,
                    'emails': recon_engine.emails,
                    'ip_addresses': recon_engine.ip_addresses
                }
                
                for analyzer_name in enabled_analyzers:
                    if analyzer_name in recon_engine.analyzers:
                        analyzer = recon_engine.analyzers[analyzer_name]
                        result = analyzer.analyze(recon_engine.results, common_data)
                        analysis_results[analyzer_name] = result
                        
                recon_engine.results['analysis'] = analysis_results
                
            # Generate reports
            self.queue.put({'type': 'status', 'text': 'Generating reports...'})
            
            report_data = {
                'domain': domain,
                'timestamp': recon_engine.timestamp,
                'results': recon_engine.results,
                'subdomains': sorted(list(recon_engine.subdomains)),
                'emails': sorted(list(recon_engine.emails)),
                'ip_addresses': sorted(list(recon_engine.ip_addresses))
            }
            
            # Generate selected output formats
            enabled_formats = [name for name, var in self.output_formats.items() if var.get()]
            
            for format_name in enabled_formats:
                if format_name in recon_engine.reporters:
                    reporter = recon_engine.reporters[format_name]
                    reporter.generate_report(report_data)
                    
            # Send completion message with history info
            self.queue.put({'type': 'result', 'text': f'\n✅ Reconnaissance completed successfully!'})
            self.queue.put({'type': 'result', 'text': f'📊 Found {len(recon_engine.subdomains)} subdomains'})
            self.queue.put({'type': 'result', 'text': f'📧 Found {len(recon_engine.emails)} email addresses'})
            self.queue.put({'type': 'result', 'text': f'🌐 Found {len(recon_engine.ip_addresses)} IP addresses'})
            self.queue.put({'type': 'result', 'text': f'📁 Reports saved to: {recon_engine.output_dir}'})
            self.queue.put({'type': 'result', 'text': f'💾 Search saved to history (search_history.json)'})
            
            self.queue.put({'type': 'complete', 'output_dir': str(recon_engine.output_dir)})
            
        except Exception as e:
            self.queue.put({'type': 'error', 'error': str(e)})
            
    def stop_reconnaissance(self):
        """Stop reconnaissance (request stop)"""
        self.queue.put({'type': 'status', 'text': 'Stopping reconnaissance...'})
        self.queue.put({'type': 'result', 'text': '⏹ Reconnaissance stopped by user'})
        
        # Note: Actual thread stopping would need more complex implementation
        # For now, just update UI state
        self.reconnaissance_complete(None)
        
    def reconnaissance_complete(self, output_dir):
        """Handle reconnaissance completion"""
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self.progress_bar.stop()
        self.progress_var.set("Reconnaissance completed")
        
        if output_dir:
            self.output_dir = output_dir
            self.open_btn.config(state="normal")
        
    def reconnaissance_error(self, error):
        """Handle reconnaissance error"""
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self.progress_bar.stop()
        self.progress_var.set("Reconnaissance failed")
        
        self.results_text.insert(tk.END, f"\n❌ Error: {error}\n")
        self.results_text.see(tk.END)
        
        messagebox.showerror("Reconnaissance Error", f"An error occurred:\n\n{error}")
        
    def clear_results(self):
        """Clear results display"""
        self.results_text.delete(1.0, tk.END)
        self.progress_var.set("Ready to start reconnaissance")
        self.open_btn.config(state="disabled")
        
    def open_output_folder(self):
        """Open output folder in file explorer"""
        if self.output_dir and os.path.exists(self.output_dir):
            try:
                # Cross-platform way to open folder
                import subprocess
                import platform
                
                if platform.system() == "Windows":
                    os.startfile(self.output_dir)
                elif platform.system() == "Darwin":  # macOS
                    subprocess.run(["open", self.output_dir])
                else:  # Linux
                    subprocess.run(["xdg-open", self.output_dir])
                    
            except Exception as e:
                messagebox.showerror("Error", f"Could not open folder:\n{e}")
        else:
            messagebox.showwarning("No Output", "No output folder available to open.")


def create_menu(root, app):
    """Create application menu"""
    menubar = tk.Menu(root)
    root.config(menu=menubar)
    
    # File menu
    file_menu = tk.Menu(menubar, tearoff=0)
    menubar.add_cascade(label="File", menu=file_menu)
    file_menu.add_command(label="Clear Results", command=app.clear_results)
    file_menu.add_separator()
    file_menu.add_command(label="Exit", command=root.quit)
    
    # Tools menu
    tools_menu = tk.Menu(menubar, tearoff=0)
    menubar.add_cascade(label="Tools", menu=tools_menu)
    tools_menu.add_command(label="Validate Domain", command=app.validate_domain)
    tools_menu.add_command(label="Check API Status", command=app.check_api_status)
    tools_menu.add_separator()
    tools_menu.add_command(label="Open Output Folder", command=app.open_output_folder)
    
    # Presets menu
    presets_menu = tk.Menu(menubar, tearoff=0)
    menubar.add_cascade(label="Presets", menu=presets_menu)
    presets_menu.add_command(label="Basic Scan", command=app.select_basic_collectors)
    presets_menu.add_command(label="Full Scan", command=app.select_full_collectors)
    presets_menu.add_separator()
    presets_menu.add_command(label="Select All Collectors", command=app.select_all_collectors)
    presets_menu.add_command(label="Select None", command=app.select_none_collectors)
    
    # Help menu
    help_menu = tk.Menu(menubar, tearoff=0)
    menubar.add_cascade(label="Help", menu=help_menu)
    help_menu.add_command(label="About", command=lambda: show_about_dialog(root))
    help_menu.add_command(label="User Guide", command=show_user_guide)
    help_menu.add_command(label="API Key Setup", command=show_api_guide)


def show_about_dialog(parent):
    """Show about dialog"""
    about_text = """
🔍 Passive Reconnaissance Tool v1.0.0

A comprehensive, non-intrusive passive information 
gathering tool for domain reconnaissance.

Features:
• WHOIS information gathering
• DNS record analysis
• SSL/TLS certificate analysis
• HTTP security analysis
• Subdomain discovery
• Technology detection
• Port scanning
• External API integration

Built with Python and Tkinter
    """
    
    messagebox.showinfo("About", about_text)


def show_user_guide():
    """Show user guide"""
    guide_text = """
📖 USER GUIDE

1. DOMAIN INPUT
   • Enter target domain (e.g., example.com)
   • No http:// prefix needed
   • Click 'Validate' to check format

2. DATA COLLECTION
   • Select which collectors to run
   • Port scanning is slower (optional)
   • API collectors need API keys

3. ANALYSIS
   • Security: SSL, DNS, headers analysis
   • Content: SEO, metadata, technology
   • Social: Social media presence

4. OUTPUT
   • Text: Human-readable reports
   • CSV: Structured data for analysis
   • JSON: Machine-readable format

5. ADVANCED OPTIONS
   • Adjust timeouts and workers
   • Enable verbose logging
   • Use quick scan mode

6. RESULTS
   • View real-time progress
   • Open output folder when complete
   • Check generated reports
    """
    
    # Create a new window for the guide
    guide_window = tk.Toplevel()
    guide_window.title("User Guide")
    guide_window.geometry("500x600")
    
    text_widget = scrolledtext.ScrolledText(guide_window, wrap=tk.WORD, padx=10, pady=10)
    text_widget.pack(fill=tk.BOTH, expand=True)
    text_widget.insert(tk.END, guide_text)
    text_widget.config(state=tk.DISABLED)


def show_api_guide():
    """Show API setup guide"""
    api_text = """
🔑 API KEY SETUP GUIDE

To enhance reconnaissance capabilities, configure API keys 
in the .env file:

1. VIRUSTOTAL_API_KEY
   • Free: 500 requests/day
   • Get from: https://www.virustotal.com/gui/my-apikey
   • Provides: Domain reputation, malware analysis

2. SHODAN_API_KEY
   • Free: 100 queries/month
   • Get from: https://account.shodan.io/
   • Provides: Infrastructure scanning, vulnerabilities

3. SECURITYTRAILS_API_KEY
   • Free: 50 queries/month
   • Get from: https://securitytrails.com/corp/api
   • Provides: Historical DNS, subdomain discovery

4. URLSCAN_API_KEY
   • Free: 1000 scans/month
   • Get from: https://urlscan.io/user/signup/
   • Provides: Website analysis, screenshots

5. CENSYS_API_ID & CENSYS_API_SECRET
   • Free: 250 queries/month
   • Get from: https://search.censys.io/register
   • Provides: Certificate data, host information

6. HUNTER_API_KEY
   • Free: 25 searches/month
   • Get from: https://hunter.io/api
   • Provides: Email discovery

SETUP:
1. Copy .env.example to .env
2. Add your API keys to the .env file
3. Restart the application
4. Use 'Check API Keys' to verify
    """
    
    # Create a new window for the API guide
    api_window = tk.Toplevel()
    api_window.title("API Key Setup")
    api_window.geometry("600x700")
    
    text_widget = scrolledtext.ScrolledText(api_window, wrap=tk.WORD, padx=10, pady=10)
    text_widget.pack(fill=tk.BOTH, expand=True)
    text_widget.insert(tk.END, api_text)
    text_widget.config(state=tk.DISABLED)


def main():
    """Main function to run the GUI"""
    # Create main window
    root = tk.Tk()
    
    # Create application
    app = ReconGUI(root)
    
    # Create menu
    create_menu(root, app)
    
    # Handle window closing
    def on_closing():
        if messagebox.askokcancel("Quit", "Do you want to quit?"):
            root.destroy()
    
    root.protocol("WM_DELETE_WINDOW", on_closing)
    
    # Start the GUI
    try:
        root.mainloop()
    except KeyboardInterrupt:
        print("\nGUI interrupted by user")


if __name__ == "__main__":
    main()