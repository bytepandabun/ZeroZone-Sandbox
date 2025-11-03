# ZeroZone Malware Analyzer (Cleaned)

## What's new
- Per-upload isolated temp folders, no collisions.
- File path preserved; reports keyed by SHA256 consistently (CLI + Flask).
- VirusTotal is optional; if no key, VT is skipped gracefully.
- Dynamic analysis is simulated by default and safely cleans only its own upload folder.
- PDF report now includes dynamic analysis section (if present).
- `main_cli.py` simplified; `hashes.json` treated as legacy.

## Quickstart
```bash
pip install -r requirements.txt
# optional: cp config.json.example config.json && edit with your VT API key
python app.py    # run Flask app on http://0.0.0.0:5000
# or CLI:
python main_cli.py /path/to/sample.exe
```

## Notes
- Uploads are stored under your system temp directory in `ZeroZoneUploads/<uuid>/`. After dynamic analysis, that specific subfolder is removed.
- If you want real dynamic analysis, integrate tools in `dynamic_analyzer.py` where marked. By default it's a safe simulation.
