
import os
import json
import hashlib
import uuid
from datetime import datetime

from flask import Flask, render_template, request, jsonify
from werkzeug.utils import secure_filename

app = Flask(__name__)

# Project folders
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MONITORED_FOLDER = os.path.join(BASE_DIR, "monitored_files")
DATA_FOLDER = os.path.join(BASE_DIR, "data")
HASH_FILE = os.path.join(DATA_FOLDER, "hashes.json")

app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024

# Create folders automatically
os.makedirs(MONITORED_FOLDER, exist_ok=True)
os.makedirs(DATA_FOLDER, exist_ok=True)


# Read saved hash records
def load_records():
    if not os.path.exists(HASH_FILE):
        return {}

    try:
        with open(HASH_FILE, "r", encoding="utf-8") as file:
            return json.load(file)
    except (json.JSONDecodeError, OSError):
        return {}


# Save hash records
def save_records(records):
    with open(HASH_FILE, "w", encoding="utf-8") as file:
        json.dump(records, file, indent=4)


# Calculate SHA-256 hash
def calculate_hash(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


# Dashboard page
@app.route("/")
def home():
    return render_template("index.html")


# Upload and register a file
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

    # Give every upload a unique stored filename
    stored_name = uuid.uuid4().hex + "_" + original_name
    file_path = os.path.join(MONITORED_FOLDER, stored_name)

    uploaded_file.save(file_path)

    # Calculate original hash
    original_hash = calculate_hash(file_path)

    records = load_records()

    records[stored_name] = {
        "name": original_name,
        "original_hash": original_hash,
        "uploaded_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }

    save_records(records)

    return jsonify({
        "message": "File successfully added for monitoring.",
        "filename": original_name
    })


# Automatically check file integrity
@app.route("/check")
def check_files():

    records = load_records()
    results = []

    for stored_name, details in records.items():

        file_path = os.path.join(MONITORED_FOLDER, stored_name)

        if not os.path.isfile(file_path):
            status = "MISSING"
            current_hash = "File not found"

        else:
            current_hash = calculate_hash(file_path)

            if current_hash == details["original_hash"]:
                status = "SAFE"
            else:
                status = "TAMPERED"

        results.append({
            "name": details["name"],
            "original_hash": details["original_hash"],
            "current_hash": current_hash,
            "status": status,
            "uploaded_at": details["uploaded_at"]
        })

    safe_count = sum(1 for item in results if item["status"] == "SAFE")
    tampered_count = sum(1 for item in results if item["status"] == "TAMPERED")
    missing_count = sum(1 for item in results if item["status"] == "MISSING")

    return jsonify({
        "files": results,
        "total": len(results),
        "safe": safe_count,
        "tampered": tampered_count,
        "missing": missing_count,
        "last_checked": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    })


# File size error
@app.errorhandler(413)
def file_too_large(error):
    return jsonify({"error": "File is too large. Maximum size is 16 MB."}), 413


if __name__ == "__main__":
    app.run(debug=True)
