import os
import sys
import json
import uuid
from flask import Flask, render_template, request, jsonify, send_file
from colorama import init, Fore, Style
import static_analyzer
import virustotal_checker
import report_generator
import data_manager
import tempfile
import dynamic_analyzer

# Initialize colorama for console output
init(autoreset=True)

# --- Flask App Configuration ---
app = Flask(__name__, template_folder='templates')

# Use a dedicated uploads root under the system temp directory
UPLOAD_ROOT = os.path.join(tempfile.gettempdir(), 'ZeroZoneUploads')
os.makedirs(UPLOAD_ROOT, exist_ok=True)
app.config['UPLOAD_ROOT'] = UPLOAD_ROOT

CONFIG_FILE = 'config.json'


def load_api_key():
    """Loads the VirusTotal API key from the config file, if present."""
    try:
        if not os.path.exists(CONFIG_FILE):
            print(f"{Fore.YELLOW}[!] {CONFIG_FILE} not found. VT lookups will be skipped.{Style.RESET_ALL}")
            return None
        with open(CONFIG_FILE, 'r') as f:
            config = json.load(f)
            api_key = config.get('virustotal_api_key')
            if not api_key:
                print(f"{Fore.YELLOW}[!] 'virustotal_api_key' missing in {CONFIG_FILE}. VT lookups will be skipped.{Style.RESET_ALL}")
            return api_key
    except Exception as e:
        print(f"{Fore.RED}[!] Error loading config file: {e}{Style.RESET_ALL}")
        return None


def get_vt_api_key():
    return load_api_key()


def _new_upload_dir():
    """Create a per-upload unique subdirectory to avoid collisions and enable safe cleanup."""
    subdir = os.path.join(app.config['UPLOAD_ROOT'], str(uuid.uuid4()))
    os.makedirs(subdir, exist_ok=True)
    return subdir


@app.route('/', methods=['GET'])
def home():
    """Renders the homepage with a list of available reports."""
    reports = data_manager.load_all_reports()
    return render_template('index.html', reports=reports)


@app.route('/upload', methods=['POST', 'GET'])
def upload_file():
    """Handles file uploads and initiates analysis."""
    if request.method == 'GET':
        # Fall back to template if present, otherwise a tiny JSON
        try:
            return render_template('upload.html')
        except Exception:
            return jsonify({"message": "POST a file to this endpoint."}), 200

    if 'file' not in request.files:
        return jsonify({"error": "No file part"}), 400
    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400

    # Save into a unique per-upload subdir to prevent collisions
    upload_dir = _new_upload_dir()
    original_name = os.path.basename(file.filename)
    saved_path = os.path.join(upload_dir, original_name)
    try:
        file.save(saved_path)
    except Exception as e:
        return jsonify({"error": f"Failed to save upload: {e}"}), 500

    # Compute sha256 (key) based on file content
    sha256_hash = data_manager.calculate_file_hashes_from_path(saved_path)
    if not sha256_hash:
        return jsonify({"error": "Failed to calculate file hash."}), 500

    # If report exists, reuse but update file path and original filename
    cached_report = data_manager.load_existing_report(sha256_hash)
    if cached_report:
        print(f"{Fore.GREEN}[+] Report for {original_name} found in cache. Loading...{Style.RESET_ALL}")
        cached_report['static_report']['file_path'] = saved_path
        cached_report['static_report']['original_filename'] = original_name
        data_manager.save_analysis_data(sha256_hash, cached_report)
        return jsonify({"message": "Analysis report loaded from cache.", "sha256": sha256_hash, "report": cached_report}), 200

    # Perform static analysis
    print(f"{Fore.YELLOW}[*] Performing static analysis on {original_name}...{Style.RESET_ALL}")
    static_report = static_analyzer.analyze_file(saved_path)
    if not static_report:
        return jsonify({"error": "Static analysis failed"}), 500

    static_report['original_filename'] = original_name
    static_report['file_path'] = saved_path

    # Query VirusTotal (optional)
    vt_api_key = get_vt_api_key()
    vt_report = None
    if vt_api_key:
        print(f"{Fore.YELLOW}[*] Querying VirusTotal...{Style.RESET_ALL}")
        vt_report = virustotal_checker.query_virustotal(vt_api_key, sha256_hash)
    else:
        print(f"{Fore.YELLOW}[~] VT API key not configured, skipping VT lookup.{Style.RESET_ALL}")
        vt_report = {'sha256': sha256_hash, 'detection_stats': {}}

    # Generate and save the final report
    report = report_generator.generate_final_report(static_report, vt_report)
    data_manager.save_analysis_data(sha256_hash, report)
    print(f"{Fore.GREEN}[+] Analysis complete. Report saved.{Style.RESET_ALL}")

    return jsonify({"message": "Analysis complete.", "sha256": sha256_hash, "report": report}), 200


@app.route('/report/<sha256_hash>')
def view_report(sha256_hash):
    """Displays a single analysis report."""
    report = data_manager.load_existing_report(sha256_hash)
    if report:
        original_filename = report['static_report'].get('original_filename', 'N/A')
        try:
            return render_template('report.html', report=report, sha256_hash=sha256_hash, original_filename=original_filename)
        except Exception:
            return jsonify({"sha256": sha256_hash, "report": report}), 200
    return jsonify({"error": "No analysis found for this hash."}), 404


@app.route('/download_pdf/<sha256_hash>')
def download_pdf(sha256_hash):
    """Generates and serves a PDF report for a given hash (includes dynamic data if available)."""
    report = data_manager.load_existing_report(sha256_hash)
    if not report:
        return jsonify({"error": "No analysis found for this hash."}), 404

    dynamic_report = report.get('dynamic_report')
    pdf_filename = report_generator.generate_pdf_report(
        sha256_hash,
        report['static_report'],
        report.get('vt_report', {'detection_stats': {}}),
        dynamic_report
    )
    if pdf_filename:
        return send_file(pdf_filename, as_attachment=True)
    return jsonify({"error": "Failed to generate PDF."}), 500


@app.route('/dynamic_analysis/<sha256_hash>')
def run_dynamic_analysis(sha256_hash):
    report = data_manager.load_existing_report(sha256_hash)
    if not report:
        return jsonify({"error": "No analysis found for this hash."}), 404

    file_path = report['static_report'].get('file_path')
    if not file_path or not os.path.exists(file_path):
        return jsonify({"error": "File not found for dynamic analysis. Please re-upload it."}), 404

    dynamic_report = dynamic_analyzer.perform_dynamic_analysis(file_path, uploads_root=app.config['UPLOAD_ROOT'])
    report['dynamic_report'] = dynamic_report
    data_manager.save_analysis_data(sha256_hash, report)

    return jsonify({"message": "Dynamic analysis complete.", "sha256": sha256_hash, "report": report}), 200

if __name__ == '__main__':
    # Ensure the analysis data file exists
    if not os.path.exists(data_manager.ANALYSIS_DATA_FILE):
        with open(data_manager.ANALYSIS_DATA_FILE, 'w') as f:
            f.write('{}')
    app.run(debug=True, host='0.0.0.0', port=5000)
