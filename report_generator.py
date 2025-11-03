import os
import json
import tempfile
import matplotlib.pyplot as plt
from fpdf import FPDF
from colorama import Fore, Style


# ---------- text helpers ----------
def safe_text(text, max_line=120, max_word=48):
    """
    Make text safe for fpdf2 MultiCell by inserting wrap points in long tokens and paths.
    - Splits very long words (hashes, base64, long DLL!API) so they can wrap.
    - Inserts soft breaks after '\' and '/' to allow wrapping of long paths/URLs.
    """
    if text is None:
        return "N/A"
    s = str(text).replace("\r", " ").replace("\t", " ")

    # insert wrap opportunities after path separators
    s = s.replace("\\", "\\ ")
    s = s.replace("/", "/ ")

    # split on spaces; hard-wrap any token still too long
    parts = []
    for token in s.split(" "):
        if len(token) <= max_word:
            parts.append(token)
        else:
            chunks = [token[i:i + max_word] for i in range(0, len(token), max_word)]
            parts.append(" ".join(chunks))
    s2 = " ".join(parts)

    # fallback: if still a single super-long chunk without spaces, force breaks
    if len(s2) > max_line and " " not in s2:
        s2 = "\n".join(s2[i:i + max_line] for i in range(0, len(s2), max_line))

    return s2


def epw(pdf: FPDF) -> float:
    """
    Effective page width: total width minus left/right margins.
    Always use this instead of 0 with MultiCell to avoid width issues.
    """
    return getattr(pdf, "epw", pdf.w - pdf.l_margin - pdf.r_margin)


def _save_plot_as_png(fig_build_fn):
    """
    Windows-safe saver for matplotlib images:
    - uses mkstemp so we fully control the file descriptor
    - closes FD before writing (unlocks on Windows)
    - returns PNG path (caller must delete)
    """
    fd, path = tempfile.mkstemp(suffix=".png")
    os.close(fd)
    try:
        fig_build_fn(path)
        return path
    except Exception:
        try:
            os.remove(path)
        except Exception:
            pass
        raise


def _load_scoring_config():
    default = {
        "thresholds": {"benign_max": 2, "pua_max": 4, "suspicious_max": 6},
        "weights": {
            "static": {
                "missing_or_invalid_signature": 2,
                "pe_anomaly": 2,
                "packed_high_entropy_section": 1,
                "suspicious_imports_or_strings": 2,
                "upx_or_packer": 2
            },
            "vt": {
                "suspicious_any": 1,
                "malicious_1_to_4": 2,
                "malicious_5_plus": 4
            },
            "dynamic": {
                "autorun_persistence": 3,
                "drops_to_system_locations": 2,
                "external_network": 1
            }
        }
    }
    try:
        with open("scoring_config.json", "r", encoding="utf-8") as f:
            cfg = json.load(f)
            return cfg or default
    except Exception:
        return default


# ---------- scoring ----------
def compute_rule_based_score(static_report, vt_report=None, dynamic_report=None):
    cfg = _load_scoring_config()
    W = cfg["weights"]
    T = cfg["thresholds"]

    static_report = static_report or {}
    vt_report = vt_report or {}
    dynamic_report = dynamic_report or {}

    score = 0
    fired = []

    # static
    pe_info = static_report.get("pe_header_info", {}) or {}
    if pe_info.get("digital_signature", "No") != "Yes":
        score += W["static"]["missing_or_invalid_signature"]
        fired.append(("Missing/Invalid signature", W["static"]["missing_or_invalid_signature"], "No Authenticode present"))

    anomalies = pe_info.get("anomalies", []) or []
    if anomalies:
        score += W["static"]["pe_anomaly"]
        fired.append(("PE anomalies", W["static"]["pe_anomaly"], anomalies[:3]))

    sections = pe_info.get("sections", []) or []
    high_entropy = [s for s in sections if (s.get("entropy") or 0) > 7.0]
    if high_entropy:
        score += W["static"]["packed_high_entropy_section"]
        fired.append(("High-entropy section", W["static"]["packed_high_entropy_section"],
                      [f"{s.get('name')}:{s.get('entropy'):.2f}" for s in high_entropy[:3]]))

    sus_count = len(static_report.get("suspicious_strings", []) or [])
    if sus_count >= 1:
        score += W["static"]["suspicious_imports_or_strings"]
        fired.append(("Suspicious strings/imports", W["static"]["suspicious_imports_or_strings"], f"{sus_count} hits"))

    packer = static_report.get("packer_type", "None detected")
    if packer and packer != "None detected":
        score += W["static"]["upx_or_packer"]
        fired.append(("Packer detected", W["static"]["upx_or_packer"], packer))

    # vt
    vt_stats = vt_report.get("detection_stats", {}) if isinstance(vt_report, dict) else {}
    if vt_stats:
        mal = int(vt_stats.get("malicious", 0) or 0)
        susp = int(vt_stats.get("suspicious", 0) or 0)
        if susp >= 1:
            score += W["vt"]["suspicious_any"]
            fired.append(("VT suspicious engines", W["vt"]["suspicious_any"], susp))
        if mal >= 5:
            score += W["vt"]["malicious_5_plus"]
            fired.append(("VT malicious >=5", W["vt"]["malicious_5_plus"], mal))
        elif 1 <= mal <= 4:
            score += W["vt"]["malicious_1_to_4"]
            fired.append(("VT malicious 1-4", W["vt"]["malicious_1_to_4"], mal))

    # dynamic
    dr = dynamic_report or {}
    reg_new = (dr.get("registry_changes", {}) or {}).get("new_keys", []) or []
    if any("CurrentVersion\\Run" in k for k in reg_new):
        score += W["dynamic"]["autorun_persistence"]
        fired.append(("Autorun persistence", W["dynamic"]["autorun_persistence"], reg_new[:2]))

    created_files = (dr.get("file_system_changes", {}) or {}).get("created_files", []) or []
    if any(("\\ProgramData\\" in f or "\\Users\\Public\\" in f) for f in created_files):
        score += W["dynamic"]["drops_to_system_locations"]
        fired.append(("Drops to ProgramData/Public", W["dynamic"]["drops_to_system_locations"], created_files[:2]))

    conns = (dr.get("network_activity", {}) or {}).get("connections", []) or []
    def _is_private(ip_s):
        return (ip_s.startswith("10.") or
                ip_s.startswith("192.168.") or
                ip_s.startswith("172.16.") or
                ip_s.startswith("172.17.") or
                ip_s.startswith("172.18.") or
                ip_s.startswith("172.19.") or
                ip_s.startswith("172.20.") or
                ip_s.startswith("172.21.") or
                ip_s.startswith("172.22.") or
                ip_s.startswith("172.23.") or
                ip_s.startswith("172.24.") or
                ip_s.startswith("172.25.") or
                ip_s.startswith("172.26.") or
                ip_s.startswith("172.27.") or
                ip_s.startswith("172.28.") or
                ip_s.startswith("172.29.") or
                ip_s.startswith("172.30.") or
                ip_s.startswith("172.31.") or
                ip_s.startswith("127."))
    if any(not _is_private(c.split(" -> ")[0].split(":")[0]) for c in conns if " -> " in c):
        score += W["dynamic"]["external_network"]
        fired.append(("External network activity", W["dynamic"]["external_network"], conns[:2]))

    # verdict
    verdict = "Benign"
    confidence = min(100, max(0, score * 10))
    if score > T["suspicious_max"]:
        verdict = "Malicious"
    elif score > T["pua_max"]:
        verdict = "Suspicious"
    elif score > T["benign_max"]:
        verdict = "PUA"

    return {
        "score": score,
        "verdict": verdict,
        "confidence": confidence,
        "rationale": [f"{r[0]} (+{r[1]}): {safe_text(r[2])}" for r in fired],
        "breakdown": [{"indicator": r[0], "weight": r[1], "evidence": r[2]} for r in fired]
    }


# ---------- PDF generator ----------
class PDF(FPDF):
    def header(self):
        self.set_font("Arial", "B", 15)
        self.cell(0, 10, "Malware Analysis Report", align="C")
        self.ln(10)

    def kv_block(self, data):
        self.set_font("Arial", "", 10)
        for k, v in data.items():
            k = safe_text(k)
            v = safe_text(v)
            self.set_x(self.l_margin)
            self.multi_cell(epw(self), 6, f"{k}: {v}")


def generate_pdf_report(sha256_hash, static_report, vt_report=None, dynamic_report=None):
    score_obj = compute_rule_based_score(static_report, vt_report, dynamic_report)
    breakdown = score_obj["breakdown"]

    pdf = PDF()
    pdf.add_page()
    pdf.set_margins(10, 10, 10)
    pdf.set_auto_page_break(True, margin=10)

    # Overview
    pdf.set_font("Arial", "B", 12)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(epw(pdf), 8, "Overview")
    pdf.set_font("Arial", "", 10)

    vt_stats = vt_report.get("detection_stats", {}) if isinstance(vt_report, dict) else {}
    summary = {
        "SHA256": sha256_hash,
        "Filename": static_report.get("original_filename", "N/A"),
        "File Type": static_report.get("file_type", "N/A"),
        "File Size": static_report.get("file_size", "N/A"),
        "Overall Entropy": f"{static_report.get('overall_entropy', 'N/A'):.2f}",
        "Verdict": score_obj["verdict"],
        "Score": score_obj["score"],
        "Confidence": f"{score_obj['confidence']}%",
        "Suspicious Strings": len(static_report.get("suspicious_strings", []) or []),
        "YARA Matches": len(static_report.get("yara_matches", []) or []),
        "VT Malicious": vt_stats.get("malicious", "Not available"),
        "VT Suspicious": vt_stats.get("suspicious", "Not available"),
    }
    pdf.kv_block(summary)
    pdf.ln(1)

    # Indicator breakdown
    if breakdown:
        pdf.set_font("Arial", "B", 12)
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(epw(pdf), 8, "Indicator Breakdown")
        pdf.set_font("Arial", "", 10)
        for row in breakdown:
            line = f"- {row['indicator']} (+{row['weight']}): {safe_text(row['evidence'])}"
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(epw(pdf), 6, line)
        pdf.ln(1)

    # PE Header
    pe_info = static_report.get("pe_header_info", {}) or {}
    if pe_info.get("is_pe"):
        pdf.add_page()
        pdf.set_font("Arial", "B", 12)
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(epw(pdf), 8, "PE Header Information")
        pdf.set_font("Arial", "", 10)

        overview_keys = ["file_type_pe", "machine", "subsystem", "timestamp",
                         "entry_point", "image_base", "number_of_sections", "digital_signature", "imphash"]
        overview = {k: pe_info.get(k, "N/A") for k in overview_keys}
        pdf.kv_block(overview)
        pdf.ln(1)

        sections = pe_info.get("sections", []) or []
        if sections:
            pdf.set_font("Arial", "B", 11)
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(epw(pdf), 7, "Sections:")
            pdf.set_font("Arial", "", 10)
            for s in sections:
                line = f"- {s.get('name','?')} | VA:{safe_text(s.get('virtual_address'))} | VS:{safe_text(s.get('virtual_size'))} | RS:{safe_text(s.get('raw_size'))} | Entropy:{safe_text(s.get('entropy'))}"
                pdf.set_x(pdf.l_margin)
                pdf.multi_cell(epw(pdf), 6, line)

        anomalies = pe_info.get("anomalies", []) or []
        if anomalies:
            pdf.ln(1)
            pdf.set_font("Arial", "B", 11)
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(epw(pdf), 7, "PE Anomalies:")
            pdf.set_font("Arial", "", 10)
            for a in anomalies:
                pdf.set_x(pdf.l_margin)
                pdf.multi_cell(epw(pdf), 6, f"- {safe_text(a)}")

        # Entropy chart
        # Entropy chart
        if sections:
            def _build_entropy_chart(path):
                import matplotlib.pyplot as plt
                plt.figure(figsize=(6, 3))
                names = [s.get("name", "?") for s in sections]
                ents = [s.get("entropy", 0) for s in sections]
                plt.bar(names, ents)
                plt.title("Section Entropy")
                plt.ylabel("Entropy")
                plt.xlabel("Section")
                plt.tight_layout()
                plt.savefig(path, bbox_inches="tight")
                plt.close()

            img_path = _save_plot_as_png(_build_entropy_chart)
            try:
                pdf.ln(2)
                pdf.set_font("Arial", "B", 12)
                pdf.set_x(pdf.l_margin)
                pdf.multi_cell(epw(pdf), 8, "Entropy Visualization")

                # Center the image horizontally
                image_width = min(180, epw(pdf))
                x_pos = pdf.l_margin + (epw(pdf) - image_width) / 2  # Calculate centered x-position
                pdf.set_x(x_pos)
                pdf.image(img_path, w=image_width)
                print(f"{Fore.GREEN}[+] Entropy chart embedded at x={x_pos}, y={pdf.get_y()}{Style.RESET_ALL}")
            finally:
                try:
                    os.remove(img_path)
                except Exception:
                    pass

    # Dynamic analysis
    # Dynamic analysis
    if dynamic_report:
        pdf.add_page()
        pdf.set_font("Arial", "B", 12)
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(epw(pdf), 8, "Dynamic Analysis")
        pdf.set_font("Arial", "", 10)

        if dynamic_report.get("notes"):
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(epw(pdf), 6, f"Notes: {safe_text(dynamic_report['notes'])}")
            pdf.ln(1)

        pb = dynamic_report.get("process_behavior", []) or []
        if pb:
            pdf.set_font("Arial", "B", 11)
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(epw(pdf), 7, "Process Behavior:")
            pdf.set_font("Arial", "", 10)
            for line in pb:
                pdf.set_x(pdf.l_margin)
                pdf.multi_cell(epw(pdf), 6, f"- {safe_text(line)}")
            pdf.ln(1)

        fsc = dynamic_report.get("file_system_changes", {}) or {}
        created = fsc.get("created_files", []) or []
        modified = fsc.get("modified_files", []) or []
        deleted = fsc.get("deleted_files", []) or []
        if created or modified or deleted:
            pdf.set_font("Arial", "B", 11)
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(epw(pdf), 7, "File System Changes:")
            pdf.set_font("Arial", "", 10)
            for cf in created:
                pdf.set_x(pdf.l_margin)
                pdf.multi_cell(epw(pdf), 6, f"- Created: {safe_text(cf)}")
            for mf in modified:
                pdf.set_x(pdf.l_margin)
                pdf.multi_cell(epw(pdf), 6, f"- Modified: {safe_text(mf)}")
            for df in deleted:
                pdf.set_x(pdf.l_margin)
                pdf.multi_cell(epw(pdf), 6, f"- Deleted: {safe_text(df)}")
            pdf.ln(1)

        rc = dynamic_report.get("registry_changes", {}) or {}
        new_keys = rc.get("new_keys", []) or []
        if new_keys:
            pdf.set_font("Arial", "B", 11)
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(epw(pdf), 7, "Registry Changes:")
            pdf.set_font("Arial", "", 10)
            for nk in new_keys:
                pdf.set_x(pdf.l_margin)
                pdf.multi_cell(epw(pdf), 6, f"- Created: {safe_text(nk)}")
            pdf.ln(1)

        na = dynamic_report.get("network_activity", {}) or {}
        conns = na.get("connections", []) or []
        if conns:
            pdf.set_font("Arial", "B", 11)
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(epw(pdf), 7, "Network Activity:")
            pdf.set_font("Arial", "", 10)
            for c in conns:
                pdf.set_x(pdf.l_margin)
                pdf.multi_cell(epw(pdf), 6, f"- {safe_text(c)}")
            pdf.ln(1)

    # save
    filename = f"report_{sha256_hash}.pdf"
    reports_dir = os.path.join(os.path.dirname(__file__), 'reports')
    os.makedirs(reports_dir, exist_ok=True)
    outpath = os.path.join(reports_dir, filename)

    pdf.output(outpath)
    print(f"{Fore.GREEN}[+] PDF generated: {outpath}{Style.RESET_ALL}")
    return outpath


# ---------- JSON report for app.py ----------
def generate_final_report(static_report, vt_report=None, dynamic_report=None):
    score_obj = compute_rule_based_score(static_report, vt_report, dynamic_report)
    return {
        "static_report": static_report or {},
        "vt_report": vt_report or {},
        "dynamic_report": dynamic_report or None,
        "verdict_score": score_obj["score"],
        "verdict": score_obj["verdict"],
        "confidence": score_obj["confidence"],
        "rationale": score_obj["rationale"],
        "indicator_breakdown": score_obj["breakdown"]
    }