
import os
import json
import hashlib
import uuid
from datetime import datetime

from flask import Flask, render_template, request, jsonify
from werkzeug.utils import secure_filename

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATA_FOLDER = os.path.join(BASE_DIR, "data")
BASELINE_FOLDER = os.path.join(BASE_DIR, "baselines")
EVIDENCE_FOLDER = os.path.join(BASE_DIR, "evidence")

HASH_FILE = os.path.join(DATA_FOLDER, "hashes_v2.json")

app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024

os.makedirs(DATA_FOLDER, exist_ok=True)
os.makedirs(BASELINE_FOLDER, exist_ok=True)
os.makedirs(EVIDENCE_FOLDER, exist_ok=True)


def load_records():
    if not os.path.exists(HASH_FILE):
        return {}

    try:
        with open(HASH_FILE, "r", encoding="utf-8") as file:
            return json.load(file)
    except (json.JSONDecodeError, OSError):
        return {}


def save_records(records):
    temp_file = HASH_FILE + ".tmp"

    with open(temp_file, "w", encoding="utf-8") as file:
        json.dump(records, file, indent=4)

    os.replace(temp_file, HASH_FILE)


def calculate_hash(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def get_file_id(filename):
    return hashlib.sha256(
        filename.casefold().encode("utf-8")
    ).hexdigest()


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/upload", methods=["POST"])
def upload_file():

    if "file" not in request.files:
        return jsonify({"error": "Please select a file."}), 400

    uploaded_file = request.files["file"]

    if not uploaded_file.filename:
        return jsonify({"error": "No file selected."}), 400

    original_name = secure_filename(uploaded_file.filename)

    if not original_name:
        return jsonify({"error": "Invalid filename."}), 400

    file_id = get_file_id(original_name)
    records = load_records()

    temp_name = uuid.uuid4().hex + ".tmp"
    temp_path = os.path.join(EVIDENCE_FOLDER, temp_name)

    uploaded_file.save(temp_path)

    current_hash = calculate_hash(temp_path)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # FIRST UPLOAD: establish original baseline
    if file_id not in records:

        baseline_name = file_id + ".bin"
        baseline_path = os.path.join(
            BASELINE_FOLDER, baseline_name
        )

        os.replace(temp_path, baseline_path)

        records[file_id] = {
            "name": original_name,
            "original_hash": current_hash,
            "baseline_file": baseline_name,
            "uploaded_at": now,
            "latest_upload_status": "SAFE",
            "latest_upload_hash": current_hash,
            "latest_upload_at": now,
            "evidence": []
        }

        save_records(records)

        return jsonify({
            "message": "Original file registered successfully.",
            "filename": original_name,
            "status": "SAFE",
            "original_hash": current_hash,
            "current_hash": current_hash,
            "evidence_saved": False
        })

    # EXISTING FILE: compare against original baseline
    details = records[file_id]
    original_hash = details["original_hash"]

    print("ORIGINAL HASH:", original_hash)
    print("CURRENT HASH:", current_hash)
    print("FILE NAME:", original_name)
    if current_hash == original_hash:

        os.remove(temp_path)

        status = "SAFE"
        message = "File integrity verified. No changes detected."
        evidence_saved = False

    else:

        timestamp = datetime.now().strftime(
            "%Y%m%d_%H%M%S_%f"
        )

        evidence_name = (
            file_id[:12] + "_" +
            timestamp + "_" +
            uuid.uuid4().hex[:8] + ".evidence"
        )

        evidence_path = os.path.join(
            EVIDENCE_FOLDER, evidence_name
        )

        os.replace(temp_path, evidence_path)

        details["evidence"].append({
            "filename": evidence_name,
            "original_hash": original_hash,
            "modified_hash": current_hash,
            "detected_at": now
        })

        status = "TAMPERED"
        message = "File modification detected. Evidence preserved."
        evidence_saved = True

    # SAVE THE LATEST UPLOAD RESULT
    details["latest_upload_status"] = status
    details["latest_upload_hash"] = current_hash
    details["latest_upload_at"] = now

    save_records(records)

    return jsonify({
        "message": message,
        "filename": original_name,
        "status": status,
        "original_hash": original_hash,
        "current_hash": current_hash,
        "evidence_saved": evidence_saved
    })


@app.route("/check")
def check_files():

    records = load_records()
    results = []

    for file_id, details in records.items():

        baseline_path = os.path.join(
            BASELINE_FOLDER,
            details["baseline_file"]
        )

        if not os.path.isfile(baseline_path):

            status = "MISSING"
            current_hash = "File not found"

        else:

            baseline_hash = calculate_hash(baseline_path)

            if baseline_hash != details["original_hash"]:
                status = "TAMPERED"
                current_hash = baseline_hash

            else:
                status = details.get(
                    "latest_upload_status", "SAFE"
                )

                current_hash = details.get(
                    "latest_upload_hash",
                    baseline_hash
                )

        results.append({
            "name": details["name"],
            "original_hash": details["original_hash"],
            "current_hash": current_hash,
            "status": status,
            "uploaded_at": details["uploaded_at"]
        })

    safe_count = sum(
        1 for item in results if item["status"] == "SAFE"
    )

    tampered_count = sum(
        1 for item in results if item["status"] == "TAMPERED"
    )

    missing_count = sum(
        1 for item in results if item["status"] == "MISSING"
    )

    return jsonify({
        "files": results,
        "total": len(results),
        "safe": safe_count,
        "tampered": tampered_count,
        "missing": missing_count,
        "last_checked": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    })


@app.errorhandler(413)
def file_too_large(error):
    return jsonify({
        "error": "File is too large. Maximum size is 16 MB."
    }), 413


if __name__ == "__main__":
    app.run(debug=True)

