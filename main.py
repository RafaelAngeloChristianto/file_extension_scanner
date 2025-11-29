# app.py
import os
import io
import uuid
import json
import math
import hashlib
import logging
from datetime import datetime
from flask import Flask, request, render_template_string, send_file, jsonify, abort
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 200 * 1024 * 1024  # 200 MB limit
REPORT_DIR = os.path.join(os.path.abspath(os.path.dirname(__file__)), "reports")
os.makedirs(REPORT_DIR, exist_ok=True)

# Setup simple logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

# -------------------------
# Signatures (magic numbers)
# -------------------------
MAGIC_SIGNATURES = {
    b"\xFF\xD8\xFF": "JPEG Image",
    b"\x89PNG\r\n\x1A\n": "PNG Image",
    b"GIF87a": "GIF Image",
    b"GIF89a": "GIF Image",
    b"%PDF": "PDF Document",
    b"PK\x03\x04": "ZIP / DOCX / APK / JAR",
    b"Rar!\x1A\x07\x00": "RAR Archive",
    b"7z\xBC\xAF\x27\x1C": "7-Zip Archive",
    b"\x1F\x8B\x08": "GZIP Archive",
    b"BZh": "BZIP2 Archive",
    b"\x42\x5A\x68": "BZIP2 Archive",
    b"\x4D\x5A": "Windows EXE / PE",
    b"\x7FELF": "ELF Executable",
    b"\xCA\xFE\xBA\xBE": "Java Class / FAT binary marker",
    b"\xFE\xED\xFA\xCE": "Mach-O (32-bit, big endian)",
    b"\xCE\xFA\xED\xFE": "Mach-O (32-bit, little endian)",
    b"\xFE\xED\xFA\xCF": "Mach-O (64-bit, big endian)",
    b"\xCF\xFA\xED\xFE": "Mach-O (64-bit, little endian)",
    b"MZ\x90\x00": "Windows EXE (MZ header)",
    b"ID3": "MP3 Audio (ID3 tag)",
    b"\xFF\xFB": "MP3 Audio (MPEG audio frame)",
    b"RIFF": "RIFF (WAV/AVI)",
    b"OggS": "OGG Container",
    b"\x00\x00\x01\xBA": "MPEG Program Stream",
    b"\x00\x00\x01\xB3": "MPEG Video",
    b"\x66\x74\x79\x70": "MP4 / ISO Base Media (ftyp)",
    b"JFIF": "JPEG (JFIF)",
    b"WEBP": "WEBP Image (RIFF)",
    b"II*\x00": "TIFF (little endian)",
    b"MM\x00*": "TIFF (big endian)",
    b"\x42\x4D": "BMP Image",
    b"\x50\x4B\x05\x06": "ZIP empty archive (or ZIP)",
    b"\xD0\xCF\x11\xE0": "MS Office (pre-2007) - Compound File Binary (DOC/XLS/PPT)",
    b"\x50\x4B\x03\x04\x14\x00\x06\x00": "DOCX/XLSX/PPTX (ZIP-based Office)",
    b"\x1F\x9D": "Tar (old compress?)",
    b"\x75\x73\x74\x61\x72": "TAR (ustar)",
    b"\x25\x21PS-Adobe-3.0": "PostScript",
    b"\x4D\x54\x68\x64": "MIDI",
    b"\x37\x7A\xBC\xAF\x27\x1C": "7-Zip (alt signature)",
    # Add more if needed...
}

# Sort signatures by length desc to match longer first
MAGIC_SIGS_SORTED = sorted(MAGIC_SIGNATURES.items(), key=lambda x: len(x[0]), reverse=True)

# -------------------------
# Utilities
# -------------------------
def human_readable_size(num_bytes):
    for unit in ['B','KB','MB','GB','TB']:
        if num_bytes < 1024.0:
            return f"{num_bytes:3.2f} {unit}"
        num_bytes /= 1024.0
    return f"{num_bytes:.2f} PB"

def calc_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    entropy = 0.0
    length = len(data)
    for f in freq:
        if f == 0:
            continue
        p = f / length
        entropy -= p * math.log2(p)
    return entropy  # bits per byte (0-8)

def compute_hashes(data: bytes):
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    md5.update(data)
    sha1.update(data)
    sha256.update(data)
    return md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest()

def detect_magic(data: bytes):
    for sig, name in MAGIC_SIGS_SORTED:
        if data.startswith(sig):
            return name, sig.hex()
    return "Unknown", None

def hex_preview(data: bytes, length=256):
    head = data[:length]
    hex_bytes = head.hex()
    # Format nicely: group by 2 chars
    groups = [hex_bytes[i:i+2] for i in range(0, len(hex_bytes), 2)]
    # Add ASCII rendering
    ascii_repr = ''.join((chr(int(b,16)) if 32 <= int(b,16) <= 126 else '.') for b in groups)
    # Build lines like hexdump: offset  hex                          ascii
    lines = []
    for i in range(0, len(groups), 16):
        chunk = groups[i:i+16]
        hex_part = ' '.join(chunk)
        ascii_part = ''.join(ascii_repr[i:i+16])
        lines.append(f"{i:08x}  {hex_part:<48}  |{ascii_part}|")
    return "\n".join(lines)

def extension_from_filename(filename: str):
    if '.' in filename:
        return filename.rsplit('.', 1)[1].lower()
    return ''

# -------------------------
# Report building
# -------------------------
def build_report(file_bytes: bytes, filename: str, remote_addr: str = None):
    result = {}
    size = len(file_bytes)
    md5, sha1, sha256 = compute_hashes(file_bytes)
    entropy = calc_entropy(file_bytes)
    detected_type, sig_hex = detect_magic(file_bytes[:64])
    ext = extension_from_filename(filename)

    spoof = False
    spoof_note = None
    if ext:
        # Basic mapping from extensions to expected types (not exhaustive)
        ext_map = {
            "jpg": "JPEG Image", "jpeg": "JPEG Image", "png": "PNG Image", "gif": "GIF Image",
            "pdf": "PDF Document", "zip": "ZIP / DOCX / APK / JAR", "exe": "Windows EXE",
            "dll": "Windows EXE", "docx": "DOCX/XLSX/PPTX (ZIP-based Office)",
            "doc": "MS Office (pre-2007) - Compound File Binary (DOC/XLS/PPT)",
            "7z": "7-Zip Archive", "rar": "RAR Archive", "gz": "GZIP Archive",
            "mp3": "MP3 Audio (ID3 tag)", "wav": "RIFF (WAV/AVI)", "mp4": "MP4 / ISO Base Media (ftyp)",
            "apk": "ZIP / DOCX / APK", "jar": "ZIP / DOCX / APK"
        }
        expected = ext_map.get(ext)
        if expected and expected not in detected_type:
            spoof = True
            spoof_note = f"Extension .{ext} suggests {expected} but magic suggests {detected_type}"

    result.update({
        "filename": filename,
        "filesize_bytes": size,
        "filesize_human": human_readable_size(size),
        "detected_type": detected_type,
        "magic_signature_hex": sig_hex,
        "extension": ext,
        "extension_spoof": spoof,
        "extension_spoof_note": spoof_note,
        "md5": md5,
        "sha1": sha1,
        "sha256": sha256,
        "entropy_bits_per_byte": round(entropy, 4),
        "hex_preview": hex_preview(file_bytes, length=256),
        "scan_timestamp": datetime.utcnow().isoformat() + "Z",
        "uploader_ip": remote_addr
    })
    return result

# -------------------------
# HTML Template (simple)
# -------------------------
HTML_TEMPLATE = """
<!doctype html>
<html>
<head>
  <meta charset="utf-8"/>
  <title>File Forensics Scanner</title>
  <style>
    body { font-family: Inter, Arial, sans-serif; background: #efe6dd; color: #222; padding: 24px; }
    .card { background: #fff7f1; border-radius: 12px; padding: 18px; box-shadow: 0 6px 18px rgba(0,0,0,0.06); max-width: 900px; margin: auto;}
    header { display:flex; justify-content:space-between; align-items:center; }
    h1 { color: #5a3826; margin: 0; }
    .small { color: #6b4b3a; font-size: 0.9rem; }
    .result { margin-top: 18px; }
    pre { background: #f6efe9; padding: 12px; border-radius: 8px; overflow:auto; }
    .btn { background: #6b4b3a; color: #fff; padding: 8px 12px; border-radius: 8px; text-decoration:none; }
    .warn { color: #a33; font-weight:600; }
    table { width:100%; border-collapse: collapse; margin-top: 12px; }
    td, th { padding: 8px; vertical-align: top; border-bottom:1px solid rgba(0,0,0,0.04); }
    .meta { display:flex; gap:10px; flex-wrap:wrap; margin-top:8px; }
    .meta div { background:#fff3eb; padding:6px 10px; border-radius:8px; font-size:0.9rem; }
  </style>
</head>
<body>
  <div class="card">
    <header>
      <div>
        <h1>File Extensions Scanner</h1>
        <div class="small">Upload a file to identify type, hashes, entropy, and get a hex preview</div>
      </div>

    </header>

    <section style="margin-top:12px;">
      <form action="/" method="post" enctype="multipart/form-data">
        <input type="file" name="file" required>
        <button class="btn" type="submit">Scan</button>
      </form>
    </section>

    {% if report %}
    <section class="result">
      <h2>Scan result</h2>
      <div class="meta">
        <div><strong>File:</strong> {{report.filename}}</div>
        <div><strong>Size:</strong> {{report.filesize_human}}</div>
        <div><strong>Detected:</strong> {{report.detected_type}}</div>
        <div><strong>Entropy:</strong> {{report.entropy_bits_per_byte}} bits/byte</div>
        {% if report.extension_spoof %}
          <div style="background:#fff1f0; color:#8b1c1c;"><strong>Extension mismatch</strong></div>
        {% endif %}
      </div>

      <table>
        <tr><th>Field</th><th>Value</th></tr>
        <tr><td>MD5</td><td>{{report.md5}}</td></tr>
        <tr><td>SHA-1</td><td>{{report.sha1}}</td></tr>
        <tr><td>SHA-256</td><td>{{report.sha256}}</td></tr>
        <tr><td>Magic signature (hex)</td><td>{{report.magic_signature_hex}}</td></tr>
        <tr><td>Extension</td><td>{{report.extension}}</td></tr>
        <tr><td>Extension spoof note</td><td>{% if report.extension_spoof_note %} <span class="warn">{{report.extension_spoof_note}}</span> {% else %} - {% endif %}</td></tr>
        <tr><td>Uploaded from</td><td>{{report.uploader_ip}}</td></tr>
        <tr><td>Scanned at (UTC)</td><td>{{report.scan_timestamp}}</td></tr>
      </table>

      <h3>Hex preview (first 256 bytes)</h3>
      <pre>{{report.hex_preview}}</pre>

      <div style="margin-top:12px;">
        <a class="btn" href="/download/{{report_name}}">Download JSON report</a>
        <a style="margin-left:10px;" class="btn" href="/api/scan?md5={{report.md5}}">Open API lookup</a>
      </div>
    </section>
    {% endif %}
  </div>
</body>
</html>
"""

# -------------------------
# Routes
# -------------------------
@app.route("/", methods=["GET", "POST"])
def index():
    report = None
    report_name = None
    if request.method == "POST":
        if 'file' not in request.files:
            abort(400, "No file part")
        f = request.files['file']
        filename = secure_filename(f.filename) or f"upload_{uuid.uuid4().hex}"
        raw = f.read()
        report = build_report(raw, filename, remote_addr=request.remote_addr)
        # Save report to disk (JSON) with unique name
        report_name = f"{datetime.utcnow().strftime('%Y%m%dT%H%M%SZ')}_{uuid.uuid4().hex}.json"
        report_path = os.path.join(REPORT_DIR, report_name)
        with open(report_path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
        logging.info(f"Scanned {filename} from {request.remote_addr} -> {report['md5']}")
    return render_template_string(HTML_TEMPLATE, report=report, report_name=report_name)

@app.route("/download/<report_name>")
def download_report(report_name):
    safe = secure_filename(report_name)
    path = os.path.join(REPORT_DIR, safe)
    if not os.path.exists(path):
        abort(404)
    return send_file(path, as_attachment=True, download_name=safe)

@app.route("/api/scan", methods=["POST", "GET"])
def api_scan():
    """
    POST: accept multipart/form-data with 'file' and return JSON report.
    GET: if ?md5=<md5> passed, try to find a saved report with that md5 and return it.
    """
    if request.method == "POST":
        if 'file' not in request.files:
            return jsonify({"error": "no file uploaded"}), 400
        f = request.files['file']
        filename = secure_filename(f.filename) or f"upload_{uuid.uuid4().hex}"
        raw = f.read()
        report = build_report(raw, filename, remote_addr=request.remote_addr)
        # Optionally save
        report_name = f"{datetime.utcnow().strftime('%Y%m%dT%H%M%SZ')}_{uuid.uuid4().hex}.json"
        with open(os.path.join(REPORT_DIR, report_name), "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
        return jsonify(report)
    else:
        # GET behavior: lookup by md5 or list recent
        md5 = request.args.get("md5")
        if md5:
            # naive search in reports folder
            for fname in os.listdir(REPORT_DIR):
                if not fname.endswith(".json"):
                    continue
                path = os.path.join(REPORT_DIR, fname)
                try:
                    with open(path, "r", encoding="utf-8") as fh:
                        r = json.load(fh)
                    if r.get("md5") == md5:
                        return jsonify(r)
                except Exception:
                    continue
            return jsonify({"error": "md5 not found"}), 404
        else:
            # list recent reports (names + timestamps)
            items = []
            for fname in sorted(os.listdir(REPORT_DIR), reverse=True)[:50]:
                if not fname.endswith(".json"): continue
                path = os.path.join(REPORT_DIR, fname)
                try:
                    with open(path, "r", encoding="utf-8") as fh:
                        r = json.load(fh)
                    items.append({"filename": r.get("filename"), "md5": r.get("md5"), "scanned_at": r.get("scan_timestamp"), "report_name": fname})
                except Exception:
                    continue
            return jsonify({"reports": items})

# -------------------------
# Optional: Health check
# -------------------------
@app.route("/_health")
def health():
    return jsonify({"status":"ok","time": datetime.utcnow().isoformat() + "Z"})

# -------------------------
# Run
# -------------------------
if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
