#!/usr/bin/env python3
"""
Run static analysis (guest), optionally query VT using config.json, then produce final JSON + markdown + PDF
Requires: the project files in the same folder (static_analyzer.py, virustotal_checker.py, report_generator.py, config.json)
"""

import os, json, sys, argparse
import static_analyzer
import virustotal_checker
import report_generator

def load_vt_key(cfg_path='config.json'):
    if not os.path.exists(cfg_path):
        return None
    try:
        j = json.load(open(cfg_path,'r'))
        return j.get('virustotal_api_key')
    except Exception:
        return None

def write_md_summary(final_json, md_path):
    # Very small summary for quick inspection (doubles as a human readable block)
    static = final_json.get('static_report', {})
    vt = final_json.get('vt_report', {})
    dyn = final_json.get('dynamic_report', {})
    lines = []
    lines.append("# Quick Combined Report")
    lines.append("")
    lines.append(f"- SHA256: {static.get('hashes', {}).get('sha256','N/A')}")
    lines.append(f"- File: {static.get('original_filename', static.get('file_path','N/A'))}")
    ds = vt.get('detection_stats', {})
    lines.append(f"- VT detections (malicious/suspicious/undetected): {ds.get('malicious','N/A')}/{ds.get('suspicious','N/A')}/{ds.get('undetected','N/A')}")
    lines.append(f"- Verdict (rule-based): {final_json.get('verdict','N/A')} (score {final_json.get('verdict_score','N/A')})")
    lines.append("")
    lines.append("## Rationale")
    for r in final_json.get('rationale', []):
        lines.append(f"- {r}")
    text = "\n".join(lines)
    open(md_path, 'w', encoding='utf-8').write(text)
    print("[+] Written markdown summary:", md_path)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--sample', '-s', required=True, help='Path to sample on the guest VM')
    parser.add_argument('--outdir', '-o', default='artifacts', help='Output folder for reports')
    args = parser.parse_args()

    os.makedirs(args.outdir, exist_ok=True)
    sample = args.sample

    print("[*] Running static analysis...")
    static_report = static_analyzer.analyze_file(sample)
    static_report['original_filename'] = os.path.basename(sample)
    static_report['file_path'] = os.path.abspath(sample)

    print("[*] Loading VT API key (if present)...")
    vt_key = load_vt_key()
    vt_report = None
    if vt_key:
        print("[*] Querying VirusTotal...")
        vt_report = virustotal_checker.query_virustotal(vt_key, static_report['hashes']['sha256'])
        if not vt_report:
            print("[!] VT query failed or returned None; proceeding without vt data.")
            vt_report = {'sha256': static_report['hashes']['sha256'], 'detection_stats': {}}
    else:
        print("[~] No VT key; skipping VT lookup.")
        vt_report = {'sha256': static_report['hashes']['sha256'], 'detection_stats': {}}

    print("[*] Generating final report object...")
    final = report_generator.generate_final_report(static_report, vt_report, dynamic_report=None)

    # Save JSON and MD and PDF
    sha = static_report['hashes']['sha256']
    json_path = os.path.join(args.outdir, f"final_{sha}.json")
    md_path = os.path.join(args.outdir, f"final_{sha}.md")

    with open(json_path, 'w', encoding='utf-8') as f:
        json.dump(final, f, indent=2)
    print("[+] Final JSON report saved:", json_path)

    write_md_summary(final, md_path)

    # Optionally create PDF using report_generator.generate_pdf_report (it places PDF in ./reports/)
    try:
        print("[*] Generating PDF report (if fpdf & matplotlib available)...")
        pdf_path = report_generator.generate_pdf_report(sha, static_report, vt_report, dynamic_report=None)
        print("[+] PDF created at:", pdf_path)
    except Exception as e:
        print("[!] PDF generation failed or dependencies missing:", e)

    print("[+] All done. Output directory:", os.path.abspath(args.outdir))

if __name__ == '__main__':
    main()
