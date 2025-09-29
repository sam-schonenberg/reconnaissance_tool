import os
from dotenv import load_dotenv

def load_config():
    load_dotenv()
    return {
        'VIRUSTOTAL_API_KEY': os.getenv('VIRUSTOTAL_API_KEY'),
        'SHODAN_API_KEY': os.getenv('SHODAN_API_KEY'),
        'SECURITYTRAILS_API_KEY': os.getenv('SECURITYTRAILS_API_KEY'),
        'URLSCAN_API_KEY': os.getenv('URLSCAN_API_KEY'),
        'CENSYS_API_ID': os.getenv('CENSYS_API_ID'),
        'CENSYS_API_SECRET': os.getenv('CENSYS_API_SECRET'),
        'HUNTER_API_KEY': os.getenv('HUNTER_API_KEY'),
        'TIMEOUT': int(os.getenv('TIMEOUT', 10)),
        'MAX_WORKERS': int(os.getenv('MAX_WORKERS', 20)),
        'VERBOSE': os.getenv('VERBOSE', 'false').lower() == 'true'
    }