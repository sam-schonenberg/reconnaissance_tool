#!/usr/bin/env python3
"""
Full Workflow Debug - Test the complete reconnaissance workflow step by step
"""

import sys
from pathlib import Path

# Add src directory to path
project_root = Path(__file__).parent
src_path = project_root / "src"
config_path = project_root / "config"

sys.path.insert(0, str(src_path))
sys.path.insert(0, str(config_path))
sys.path.insert(0, str(project_root))

def test_full_workflow():
    """Test the complete workflow step by step"""
    print("🔍 Testing complete reconnaissance workflow...")
    
    try:
        from src.core.recon_engine import ReconEngine
        from config.settings import load_config
        
        # Use basic config to avoid API issues
        config = {
            'TIMEOUT': 10,
            'MAX_WORKERS': 5,
            'VERBOSE': True,
            'QUICK_SCAN': True,
            'SKIP_APIS': True,  # Skip APIs to avoid external dependencies
            'enabled_collectors': ['whois', 'dns'],  # Only test basic collectors
            'enabled_analyzers': ['security'],  # Only test one analyzer
            'enabled_formats': ['json']  # Only test one format
        }
        
        print("✅ Creating ReconEngine...")
        recon = ReconEngine("github.com", config)
        
        print("✅ Starting Phase 1: Basic Collection...")
        try:
            recon._phase_basic_collection()
            print(f"✅ Phase 1 complete. Results: {list(recon.results.keys())}")
            
            # Check what we collected
            for collector_name, result in recon.results.items():
                print(f"  - {collector_name}: {type(result)} with keys {list(result.keys()) if isinstance(result, dict) else 'Not a dict'}")
                
        except Exception as e:
            print(f"❌ Phase 1 failed: {e}")
            import traceback
            traceback.print_exc()
            return
        
        print("✅ Starting Phase 2: Advanced Collection...")
        try:
            recon._phase_advanced_collection()
            print(f"✅ Phase 2 complete. Results: {list(recon.results.keys())}")
        except Exception as e:
            print(f"❌ Phase 2 failed: {e}")
            import traceback
            traceback.print_exc()
            return
        
        print("✅ Starting Phase 3: Analysis...")
        try:
            recon._phase_analysis()
            print(f"✅ Phase 3 complete. Analysis keys: {list(recon.results.get('analysis', {}).keys())}")
            
            # Check analysis results structure
            if 'analysis' in recon.results:
                analysis = recon.results['analysis']
                print(f"  Analysis type: {type(analysis)}")
                if isinstance(analysis, dict):
                    for analyzer_name, analyzer_result in analysis.items():
                        print(f"  - {analyzer_name}: {type(analyzer_result)}")
                        if isinstance(analyzer_result, dict):
                            print(f"    Keys: {list(analyzer_result.keys())}")
                        
        except Exception as e:
            print(f"❌ Phase 3 (Analysis) failed: {e}")
            print("This is likely where the 'items' error occurs!")
            import traceback
            traceback.print_exc()
            return
        
        print("✅ Starting Phase 4: Report Generation...")
        try:
            recon._phase_reporting()
            print("✅ Phase 4 complete. Reports generated successfully.")
        except Exception as e:
            print(f"❌ Phase 4 (Reporting) failed: {e}")
            print("This could also be where the 'items' error occurs!")
            import traceback
            traceback.print_exc()
            return
        
        print("✅ Testing History Update...")
        try:
            recon._update_search_history("completed")
            print("✅ History update successful.")
        except Exception as e:
            print(f"❌ History update failed: {e}")
            import traceback
            traceback.print_exc()
            return
        
        print("🎉 FULL WORKFLOW TEST PASSED!")
        print(f"📊 Final stats:")
        print(f"  - Subdomains: {len(recon.subdomains)}")
        print(f"  - Emails: {len(recon.emails)}")
        print(f"  - IPs: {len(recon.ip_addresses)}")
        
    except Exception as e:
        print(f"❌ Workflow test failed: {e}")
        import traceback
        traceback.print_exc()

def test_analyzers_individually():
    """Test each analyzer individually to find the problematic one"""
    print("\n🔍 Testing analyzers individually...")
    
    try:
        from src.analyzers.security_analyzer import SecurityAnalyzer
        from src.analyzers.content_analyzer import ContentAnalyzer
        from src.analyzers.social_analyzer import SocialAnalyzer
        from src.utils.logger import setup_logger
        
        logger = setup_logger(verbose=True)
        config = {'TIMEOUT': 10}
        
        # Mock results structure
        mock_results = {
            'whois': {
                'data': {
                    'domain_name': 'github.com',
                    'registrar': 'Test Registrar',
                    'emails': ['test@github.com']
                }
            },
            'dns': {
                'data': {
                    'records': {
                        'A': ['140.82.114.3'],
                        'MX': ['1 aspmx.l.google.com.']
                    },
                    'email_security': {
                        'SPF': 'v=spf1 ip4:192.30.252.0/22',
                        'DMARC': 'Not found'
                    }
                }
            }
        }
        
        mock_discovered = {
            'subdomains': {'api.github.com', 'docs.github.com'},
            'emails': {'test@github.com'},
            'ip_addresses': {'140.82.114.3'}
        }
        
        # Test Security Analyzer
        print("🔍 Testing Security Analyzer...")
        try:
            security_analyzer = SecurityAnalyzer(config, logger)
            security_result = security_analyzer.analyze(mock_results, mock_discovered)
            print(f"✅ Security analyzer result type: {type(security_result)}")
            if isinstance(security_result, dict):
                print(f"✅ Security analyzer keys: {list(security_result.keys())}")
        except Exception as e:
            print(f"❌ Security analyzer failed: {e}")
            import traceback
            traceback.print_exc()
        
        # Test Content Analyzer
        print("🔍 Testing Content Analyzer...")
        try:
            content_analyzer = ContentAnalyzer(config, logger)
            content_result = content_analyzer.analyze(mock_results, mock_discovered)
            print(f"✅ Content analyzer result type: {type(content_result)}")
            if isinstance(content_result, dict):
                print(f"✅ Content analyzer keys: {list(content_result.keys())}")
        except Exception as e:
            print(f"❌ Content analyzer failed: {e}")
            import traceback
            traceback.print_exc()
        
        # Test Social Analyzer
        print("🔍 Testing Social Analyzer...")
        try:
            social_analyzer = SocialAnalyzer(config, logger)
            social_result = social_analyzer.analyze(mock_results, mock_discovered)
            print(f"✅ Social analyzer result type: {type(social_result)}")
            if isinstance(social_result, dict):
                print(f"✅ Social analyzer keys: {list(social_result.keys())}")
        except Exception as e:
            print(f"❌ Social analyzer failed: {e}")
            import traceback
            traceback.print_exc()
        
    except Exception as e:
        print(f"❌ Analyzer testing failed: {e}")
        import traceback
        traceback.print_exc()

def test_reporters_individually():
    """Test each reporter individually"""
    print("\n🔍 Testing reporters individually...")
    
    try:
        from src.reporters.json_reporter import JsonReporter
        from src.utils.logger import setup_logger
        import tempfile
        
        logger = setup_logger(verbose=True)
        
        # Create temporary directory
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            
            # Mock report data
            mock_report_data = {
                'domain': 'github.com',
                'timestamp': '20241201_120000',
                'results': {
                    'whois': {'data': {'domain_name': 'github.com'}},
                    'dns': {'data': {'records': {'A': ['140.82.114.3']}}}
                },
                'subdomains': ['api.github.com'],
                'emails': ['test@github.com'],
                'ip_addresses': ['140.82.114.3']
            }
            
            print("🔍 Testing JSON Reporter...")
            try:
                json_reporter = JsonReporter(temp_path, logger)
                json_reporter.generate_report(mock_report_data)
                print("✅ JSON reporter successful")
            except Exception as e:
                print(f"❌ JSON reporter failed: {e}")
                import traceback
                traceback.print_exc()
        
    except Exception as e:
        print(f"❌ Reporter testing failed: {e}")
        import traceback
        traceback.print_exc()

def main():
    """Main debug function"""
    print("🔍 FULL WORKFLOW DEBUG")
    print("=" * 50)
    
    # Test the complete workflow
    test_full_workflow()
    
    # Test components individually
    test_analyzers_individually()
    test_reporters_individually()

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"❌ Debug failed: {e}")
        import traceback
        traceback.print_exc()