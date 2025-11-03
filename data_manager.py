import json
import os
from colorama import Fore, Style
import hashlib

ANALYSIS_DATA_FILE = 'analysis_data.json'
HASHES_FILE = 'hashes.json'


def calculate_file_hashes_from_path(file_path):
    """Calculates SHA256 hash for a file from its path."""
    sha256_hasher = hashlib.sha256()
    try:
        with open(file_path, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b''):
                sha256_hasher.update(chunk)
    except IOError as e:
        print(f"{Fore.RED}[!] Error reading file for hashing: {e}{Style.RESET_ALL}")
        return None
    return sha256_hasher.hexdigest()


def load_all_reports():
    """Loads all previously analyzed data from the JSON file."""
    if os.path.exists(ANALYSIS_DATA_FILE):
        try:
            with open(ANALYSIS_DATA_FILE, 'r') as f:
                return json.load(f)
        except json.JSONDecodeError as e:
            print(
                f"{Fore.RED}[!] Error reading {ANALYSIS_DATA_FILE}: {e}. Starting with a new empty file.{Style.RESET_ALL}")
            return {}
    return {}

def load_existing_report(sha256_hash):
    """Loads a specific report from the JSON file based on its hash."""
    data = load_all_reports()
    return data.get(sha256_hash)

def save_analysis_data(sha256_hash, report):
    """Saves a new analysis report to the detailed reports JSON file using the SHA256 hash as the key."""
    data = load_all_reports()
    data[sha256_hash] = report
    try:
        with open(ANALYSIS_DATA_FILE, 'w') as f:
            json.dump(data, f, indent=4)
        print(f"{Fore.GREEN}[+] Detailed analysis report saved to {ANALYSIS_DATA_FILE}{Style.RESET_ALL}")
    except Exception as e:
        print(f"{Fore.RED}[!] Error saving analysis data: {e}{Style.RESET_ALL}")