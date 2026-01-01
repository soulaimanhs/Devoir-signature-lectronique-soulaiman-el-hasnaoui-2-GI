from flask import Flask, render_template, request, send_file
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from datetime import datetime
import sqlite3
import os

app = Flask(__name__)

UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)


def init_db():
    conn = sqlite3.connect("signatures.db")
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS signatures (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT,
            signature BLOB,
            timestamp TEXT
        )
    """)
    conn.commit()
    conn.close()

init_db()


with open("keys/private_key.pem", "rb") as f:
    private_key = serialization.load_pem_private_key(
        f.read(),
        password=b"secret123"
    )

with open("keys/public_key.pem", "rb") as f:
    public_key = serialization.load_pem_public_key(f.read())


@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        file = request.files["file"]
        data = file.read()

        timestamp = datetime.utcnow().isoformat()
        data_to_sign = data + timestamp.encode()

        signature = private_key.sign(
            data_to_sign,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        with open(os.path.join(UPLOAD_FOLDER, "signature.bin"), "wb") as f:
            f.write(signature)

        with open(os.path.join(UPLOAD_FOLDER, "timestamp.txt"), "w") as f:
            f.write(timestamp)

        conn = sqlite3.connect("signatures.db")
        c = conn.cursor()
        c.execute(
            "INSERT INTO signatures (filename, signature, timestamp) VALUES (?, ?, ?)",
            (file.filename, signature, timestamp)
        )
        conn.commit()
        conn.close()

        return send_file(
            os.path.join(UPLOAD_FOLDER, "signature.bin"),
            as_attachment=True
        )

    return render_template("index.html")

@app.route("/verify", methods=["GET", "POST"])
def verify():
    message = None

    if request.method == "POST":
        file = request.files["file"]
        signature_file = request.files["signature"]

        data = file.read()
        sig = signature_file.read()

        try:
            with open(os.path.join(UPLOAD_FOLDER, "timestamp.txt"), "r") as f:
                timestamp = f.read()

            data_to_verify = data + timestamp.encode()

            public_key.verify(
                sig,
                data_to_verify,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )

            message = " Signature VALIDE"

        except Exception:
            message = " Signature NON valide"

    return render_template("verify.html", message=message)

if __name__ == "__main__":
    app.run(debug=True)
