import requests
import json
from colorama import Fore, Style


def query_virustotal(api_key, sha256_hash):
    """
    Queries the VirusTotal API for a given SHA256 hash.

    Args:
        api_key (str): The VirusTotal API key.
        sha256_hash (str): The SHA256 hash of the file.

    Returns:
        dict: The analysis report from VirusTotal, or None if an error occurs.
    """
    if not api_key:
        print(f"{Fore.RED}[!] API key is not configured. Cannot query VirusTotal.{Style.RESET_ALL}")
        return None

    headers = {"x-apikey": api_key}

    # Correct URL construction to avoid malformed URL issue
    url = "https://www.virustotal.com/api/v3/files/" + sha256_hash

    try:
        response = requests.get(url, headers=headers)
        if response.status_code == 200:
            vt_data = response.json()
            attributes = vt_data.get('data', {}).get('attributes', {})
            stats = attributes.get('last_analysis_stats', {})
            return {
                'sha256': attributes.get('sha256'),
                'detection_stats': stats
            }
        elif response.status_code == 404:
            print(f"{Fore.YELLOW}[!] File not found in VirusTotal database.{Style.RESET_ALL}")
            return {'sha256': sha256_hash, 'detection_stats': {'not_found': True}}
        else:
            print(f"{Fore.RED}[!] VT API error {response.status_code}: {response.text}{Style.RESET_ALL}")
            return None
    except requests.exceptions.RequestException as e:
        print(f"{Fore.RED}[!] A network error occurred: {e}{Style.RESET_ALL}")
        return None