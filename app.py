import time
from urllib.parse import urlparse
import joblib
import pandas as pd
from flask import Flask, jsonify, render_template, request
from features import extract_url_features

app = Flask(__name__)
model = joblib.load("model_ceklink.joblib")

def build_reasons(feat: dict) -> list:
    reasons = []
    if feat["has_ip"]:
        reasons.append("URL menggunakan alamat IP langsung, bukan nama domain resmi.")
    if feat["has_at_symbol"]:
        reasons.append("Terdapat simbol '@' yang sering dipakai untuk menyamarkan tujuan asli.")
    if not feat["is_https"]:
        reasons.append("Tautan tidak menggunakan protokol terenkripsi HTTPS.")
    if feat["suspicious_keywords"] > 0:
        reasons.append(f"Ditemukan {feat['suspicious_keywords']} kata kunci pemicu urgensi/manipulasi.")
    if feat["subdomain_count"] >= 2:
        reasons.append("Struktur subdomain terlalu bertingkat.")
    if feat["url_length"] > 75:
        reasons.append("Panjang URL melebihi batas wajar (> 75 karakter).")
    if not reasons:
        reasons.append("Struktur domain normal, menggunakan HTTPS, dan tidak ada pola manipulatif.")
    return reasons

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/predict", methods=["POST"])
def predict():
    start_time = time.time()
    data = request.get_json(silent=True) or {}
    raw_url = (data.get("url") or "").strip()

    if not raw_url:
        return jsonify({"error": "Input kosong. Masukkan URL yang ingin diperiksa."}), 400

    parsed = urlparse(raw_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return jsonify({"error": "Format tidak valid. Awali URL dengan http:// atau https://"}), 400

    feat = extract_url_features(raw_url)
    df_input = pd.DataFrame([feat])
    prob_phishing = float(model.predict_proba(df_input)[0][1])

    if prob_phishing >= 0.70:
        status = "phishing"
    elif prob_phishing >= 0.40:
        status = "mencurigakan"
    else:
        status = "aman"

    elapsed = round(time.time() - start_time, 4)
    return jsonify({
        "url": raw_url,
        "status": status,
        "skor_keyakinan": round(prob_phishing * 100, 1),
        "alasan": build_reasons(feat),
        "waktu_respons_detik": elapsed
    })

if __name__ == "__main__":
    app.run(debug=True, port=5000)