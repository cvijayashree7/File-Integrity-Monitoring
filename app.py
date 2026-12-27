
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

HASH_ALGORITHMS = ("md5", "sha1", "sha256")


# LOAD SAVED RECORDS
def load_records():

    if not os.path.exists(HASH_FILE):
        return {}

    try:
        with open(HASH_FILE, "r", encoding="utf-8") as file:
            return json.load(file)

    except (json.JSONDecodeError, OSError):
        return {}


# SAVE RECORDS
def save_records(records):

    temp_file = HASH_FILE + ".tmp"

    with open(temp_file, "w", encoding="utf-8") as file:
        json.dump(records, file, indent=4)

    os.replace(temp_file, HASH_FILE)


# CALCULATE ALL THREE HASHES
def calculate_hashes(file_path):

    hashers = {
        "md5": hashlib.md5(),
        "sha1": hashlib.sha1(),
        "sha256": hashlib.sha256()
    }

    with open(file_path, "rb") as file:

        for chunk in iter(lambda: file.read(4096), b""):

            for hasher in hashers.values():
                hasher.update(chunk)

    return {
        name: hasher.hexdigest()
        for name, hasher in hashers.items()
    }


# MIGRATE OLD SHA-256 RECORDS WHEN POSSIBLE
def get_original_hashes(details):

    saved_hashes = details.get("original_hashes")

    if isinstance(saved_hashes, dict) and all(
        saved_hashes.get(name) for name in HASH_ALGORITHMS
    ):
        return saved_hashes, False, False

    old_sha256 = details.get("original_hash")
    baseline_name = details.get("baseline_file")

    if baseline_name:

        baseline_path = os.path.join(
            BASELINE_FOLDER, baseline_name
        )

        if os.path.isfile(baseline_path):

            baseline_hashes = calculate_hashes(baseline_path)

            if baseline_hashes["sha256"] == old_sha256:

                details["original_hashes"] = baseline_hashes

                return baseline_hashes, False, True

    # Old record cannot be fully migrated.
    return {
        "md5": None,
        "sha1": None,
        "sha256": old_sha256
    }, True, False


# GET LATEST UPLOAD HASHES
def get_latest_hashes(details, original_hashes):

    saved_hashes = details.get("latest_upload_hashes")

    if isinstance(saved_hashes, dict) and all(
        saved_hashes.get(name) for name in HASH_ALGORITHMS
    ):
        return saved_hashes

    latest_sha256 = details.get(
        "latest_upload_hash",
        original_hashes.get("sha256")
    )

    if (
        details.get("latest_upload_status", "SAFE") == "SAFE"
        and latest_sha256 == original_hashes.get("sha256")
        and all(original_hashes.get(name) for name in HASH_ALGORITHMS)
    ):
        return original_hashes

    return {
        "md5": None,
        "sha1": None,
        "sha256": latest_sha256
    }


# GENERATE FILE ID
def get_file_id(filename):

    return hashlib.sha256(
        filename.casefold().encode("utf-8")
    ).hexdigest()


# HOME PAGE
@app.route("/")
def home():

    return render_template("index.html")


# UPLOAD FILE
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

    # Calculate MD5, SHA-1 and SHA-256
    current_hashes = calculate_hashes(temp_path)

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # FIRST UPLOAD: ESTABLISH ORIGINAL BASELINE
    if file_id not in records:

        baseline_name = file_id + ".bin"

        baseline_path = os.path.join(
            BASELINE_FOLDER, baseline_name
        )

        os.replace(temp_path, baseline_path)

        records[file_id] = {

            "name": original_name,

            "original_hashes": current_hashes,
            "original_hash": current_hashes["sha256"],

            "baseline_file": baseline_name,

            "uploaded_at": now,

            "latest_upload_status": "SAFE",

            "latest_upload_hashes": current_hashes,
            "latest_upload_hash": current_hashes["sha256"],

            "latest_upload_at": now,

            "evidence": [],

            # FIRST UPLOAD HISTORY
            "upload_history": [
                {
                    "upload_number": 1,
                    "filename": original_name,
                    "uploaded_at": now,
                    "status": "SAFE",
                    "original_hashes": current_hashes,
                    "current_hashes": current_hashes,
                    "evidence_saved": False
                }
            ]
        }

        save_records(records)

        return jsonify({

            "message": "Original file registered successfully.",

            "filename": original_name,

            "status": "SAFE",

            "original_hashes": current_hashes,
            "current_hashes": current_hashes,

            "original_hash": current_hashes["sha256"],
            "current_hash": current_hashes["sha256"],

            "evidence_saved": False
        })

    # EXISTING FILE: COMPARE WITH ORIGINAL HASHES

    details = records[file_id]

    original_hashes, legacy_mode, migrated = get_original_hashes(details)

    print("ORIGINAL HASHES:", original_hashes)
    print("CURRENT HASHES:", current_hashes)
    print("FILE NAME:", original_name)

    if legacy_mode:

        # Older records may only have SHA-256.
        hashes_match = (
            current_hashes["sha256"] == original_hashes["sha256"]
        )

    else:

        # All three hashes must match.
        hashes_match = all(
            current_hashes[name] == original_hashes[name]
            for name in HASH_ALGORITHMS
        )

    if hashes_match:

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

        details.setdefault("evidence", []).append({

            "filename": evidence_name,

            "original_hashes": original_hashes,

            "modified_hashes": current_hashes,

            "original_hash": original_hashes["sha256"],

            "modified_hash": current_hashes["sha256"],

            "detected_at": now
        })

        status = "TAMPERED"

        message = "File modification detected. Evidence preserved."

        evidence_saved = True

    # SAVE EVERY UPLOAD IN HISTORY

    history = details.setdefault("upload_history", [])

    # Initialize history for older records.
    if not history:

        history.append({
            "upload_number": 1,
            "filename": original_name,
            "uploaded_at": details.get("uploaded_at", now),
            "status": "SAFE",
            "original_hashes": original_hashes,
            "current_hashes": original_hashes,
            "evidence_saved": False
        })

        # Preserve the latest known older upload, if available.
        old_latest_at = details.get("latest_upload_at")

        if old_latest_at and old_latest_at != details.get("uploaded_at"):

            history.append({
                "upload_number": 2,
                "filename": original_name,
                "uploaded_at": old_latest_at,
                "status": details.get("latest_upload_status", "SAFE"),
                "original_hashes": original_hashes,
                "current_hashes": get_latest_hashes(
                    details, original_hashes
                ),
                "evidence_saved": None
            })

    # ADD THE CURRENT UPLOAD
    history.append({

        "upload_number": len(history) + 1,

        "filename": original_name,

        "uploaded_at": now,

        "status": status,

        "original_hashes": original_hashes,

        "current_hashes": current_hashes,

        "evidence_saved": evidence_saved
    })

    # SAVE LATEST UPLOAD RESULT

    details["latest_upload_status"] = status

    details["latest_upload_hashes"] = current_hashes

    details["latest_upload_hash"] = current_hashes["sha256"]

    details["latest_upload_at"] = now

    save_records(records)

    return jsonify({

        "message": message,

        "filename": original_name,

        "status": status,

        "original_hashes": original_hashes,

        "current_hashes": current_hashes,

        "original_hash": original_hashes["sha256"],

        "current_hash": current_hashes["sha256"],

        "evidence_saved": evidence_saved
    })


# UPLOAD HISTORY
@app.route("/history")
def upload_history():

    records = load_records()

    history_results = []

    for file_id, details in records.items():

        history = details.get("upload_history", [])

        for item in history:

            history_results.append({

                "filename": item["filename"],

                "upload_number": item["upload_number"],

                "uploaded_at": item["uploaded_at"],

                "status": item["status"],

                "original_hashes": item["original_hashes"],

                "current_hashes": item["current_hashes"],

                "evidence_saved": item["evidence_saved"]
            })

    history_results.sort(
        key=lambda item: item["uploaded_at"],
        reverse=True
    )

    return jsonify({

        "total_uploads": len(history_results),

        "history": history_results
    })


# CHECK FILE INTEGRITY
@app.route("/check")
def check_files():

    records = load_records()

    results = []

    records_changed = False

    for file_id, details in records.items():

        original_hashes, legacy_mode, migrated = get_original_hashes(details)

        if migrated:
            records_changed = True

        baseline_path = os.path.join(
            BASELINE_FOLDER,
            details["baseline_file"]
        )

        if not os.path.isfile(baseline_path):

            status = "MISSING"

            current_hashes = {
                "md5": None,
                "sha1": None,
                "sha256": "File not found"
            }

        else:

            baseline_hashes = calculate_hashes(baseline_path)

            if legacy_mode:

                baseline_modified = (
                    baseline_hashes["sha256"]
                    != original_hashes["sha256"]
                )

            else:

                baseline_modified = any(
                    baseline_hashes[name] != original_hashes[name]
                    for name in HASH_ALGORITHMS
                )

            if baseline_modified:

                status = "TAMPERED"

                current_hashes = baseline_hashes

            else:

                status = details.get(
                    "latest_upload_status", "SAFE"
                )

                current_hashes = get_latest_hashes(
                    details, original_hashes
                )

        results.append({

            "name": details["name"],

            "original_hashes": original_hashes,

            "current_hashes": current_hashes,

            "original_hash": original_hashes["sha256"],

            "current_hash": current_hashes["sha256"],

            "status": status,

            "uploaded_at": details["uploaded_at"]
        })

    if records_changed:
        save_records(records)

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


# FILE SIZE ERROR
@app.errorhandler(413)
def file_too_large(error):

    return jsonify({

        "error": "File is too large. Maximum size is 16 MB."

    }), 413


if __name__ == "__main__":

    app.run(debug=True)


