import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, f1_score
from sklearn.model_selection import train_test_split
from features import extract_url_features

# Dataset awal (0 = Aman, 1 = Phishing)
dataset = [
    ("https://unsia.ac.id", 0),
    ("https://www.google.com", 0),
    ("https://github.com/login", 0),
    ("https://www.tokopedia.com", 0),
    ("https://www.bca.co.id", 0),
    ("https://kemdikbud.go.id", 0),
    ("https://www.kompas.com", 0),
    ("https://docs.python.org/3/", 0),
    ("https://www.youtube.com/watch?v=dQw4w9WgXcQ", 0),
    ("https://www.linkedin.com/feed/", 0),
    ("http://192.168.1.10/login-bank-verify.php", 1),
    ("http://update-paket-kurir-jne.xyz/cek-resi", 1),
    ("https://undangandigital-pernikahan@bit-fake.top/buka.apk", 1),
    ("http://bansos-kemensos-gratis2026.site/daftar", 1),
    ("http://secure-login-bca-verifikasi-akun.com/auth", 1),
    ("http://klaim-hadiah-dana-kaget-gratis.online/login", 1),
    ("http://203.0.113.45/account/verify/update", 1),
    ("http://klik-undangan-resmi-wa.info/download", 1),
    ("http://verifikasi-rekening-bank-bri-secure.net/id", 1),
    ("http://portal-akademik-login@phish-domain.xyz", 1),
]

rows = []
for url, label in dataset:
    feat = extract_url_features(url)
    feat["label"] = label
    rows.append(feat)

df = pd.DataFrame(rows)
X = df.drop(columns=["label"])
y = df["label"]

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.3, random_state=42, stratify=y
)

model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X_train, y_train)

y_pred = model.predict(X_test)
print(f"Akurasi Awal : {accuracy_score(y_test, y_pred):.2%}")
print(f"F1-Score Awal: {f1_score(y_test, y_pred):.2%}")
print("\nLaporan Klasifikasi:\n", classification_report(y_test, y_pred))

joblib.dump(model, "model_ceklink.joblib")
print("Model berhasil disimpan ke model_ceklink.joblib")