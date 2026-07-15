import requests
import json

# Alamat API Django Anda
API_URL = 'http://127.0.0.1:8000/api/scan/'

# URL yang ingin kita tes (Ganti dengan URL apa saja yang Anda mau)
# Ini adalah contoh URL Phishing yang memakai banyak subdomain
target = {'url': 'http://secure.login.bca.co.id.update-data-pelanggan.com'} 

print(f"[*] Mengirim URL ke API: {target['url']}")
print("[*] Menunggu analisis Machine Learning...\n")

# Mengirim request POST persis seperti yang akan dilakukan Next.js nanti
response = requests.post(API_URL, json=target)

# Menampilkan hasil balasan dari Django
print("=== HASIL PREDIKSI ===")
print(f"Status Code: {response.status_code}")
print(f"Isi Balasan Server:\n{response.text[:500]}") # Kita potong 500 huruf pertama agar tidak kepanjangan