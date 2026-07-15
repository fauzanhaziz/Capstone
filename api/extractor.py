import pandas as pd
import requests
from bs4 import BeautifulSoup, XMLParsedAsHTMLWarning
import tldextract
import math
import re
import os
import csv
import warnings
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed

# [+] REDAM WARNING XML DARI BEAUTIFULSOUP
warnings.filterwarnings("ignore", category=XMLParsedAsHTMLWarning)

# ==============================================================================
# 1. KONSTANTA TARGET BRAND & PHISHING KEYWORDS
# ==============================================================================
BRANDS_LONG = [
    'shopee', 'tokopedia', 'lazada', 'bukalapak', 'blibli', 'tiktokshop', 
    'tiktok-shop', 'tokped', 'zalora', 'bhinneka', 'sociolla', 'orami', 
    'matahari', 'mapemall', 'elevenia', 'jakartanotebook', 'ralali', 
    'sorabel', 'hijabenka', 'gopay', 'shopeepay', 'linkaja', 'jenius', 
    'digibank', 'akulaku', 'kredivo', 'indodana', 'spaylater', 'cicilan', 
    'klikbca', 'mybca', 'brimo', 'bnidirect', 'bnilife', 'mandirionline', 
    'bankbsi', 'livin', 'mbanking', 'internetbanking', 'ebanking', 
    'ibanking', 'permata', 'danamon', 'ocbc', 'sinarmas', 'niaga', 
    'muamalat', 'syariah', 'tabungan', 'pinjaman', 'sicepat', 'anteraja', 
    'gosend', 'shipper', 'lalamove', 'deliveree', 'idexpress', 
    'ninjaxpress', 'wahana', 'gojek', 'maxim', 'indriver', 'bluebird', 
    'traveloka', 'tiket', 'pegipegi', 'misteraladin', 'airasia', 'lionair', 
    'garuda', 'vidio', 'iflix', 'viu', 'genflix', 'telkomsel', 'indosat', 
    'xl-axiata', 'smartfren', 'mytelkomsel', 'myindosat', 'myxl', 
    'tokenstrum', 'loket', 'ppob', 'listrik'
]

BRANDS_SHORT = [
    'bca', 'bri', 'bni', 'bsi', 'btn', 'cimb', 'ovo', 'dana', 'flip', 
    'jne', 'jnt', 'grab', 'panin', 'bibit', 'mandiri', 'bpd', 'bpr', 'bprs'
]

TARGET_BRANDS = BRANDS_LONG + BRANDS_SHORT

# [+] DAFTAR KATA KUNCI UNTUK PATH
PHISHING_KEYWORDS = [
    'login', 'log1n', 'signin', 'sign-in', 'verifikasi', 'verification', 
    'update', 'secure', 'akun', 'account', 'banking', 'klaim', 'hadiah', 
    'bonus', 'undian', 'get-free', 'reward'
]

# ==============================================================================
# 2. FUNGSI EKSTRAKSI FITUR LEKSIKAL (URL)
# ==============================================================================
def calc_entropy(text):
    if not text: return 0.0
    entropy = 0.0
    for x in set(text):
        p_x = text.count(x) / len(text)
        entropy += - p_x * math.log2(p_x)
    return round(entropy, 4)

def levenshtein_distance(s1, s2):
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]

def get_subdomain_count(url):
    try:
        extracted = tldextract.extract(url)
        subdomain = extracted.subdomain
        if not subdomain:
            return 0
        return len(subdomain.split('.'))
    except:
        return 0

def get_url_features(url):
    ext = tldextract.extract(url)
    domain = ext.domain
    tld = ext.suffix
    
    brand_dist = min([levenshtein_distance(domain, brand) for brand in TARGET_BRANDS]) if domain else 0
    
    ip_pattern = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')
    has_ip = 1 if ip_pattern.match(domain) else 0
    
    bad_tlds = ['xyz', 'tk', 'ml', 'ga', 'cf', 'gq', 'pw', 'top', 'club', 'online', 'site', 'fun', 'live', 'work', 'click']
    bad_tld = 1 if tld in bad_tlds else 0
    
    has_at = 1 if '@' in url else 0
    url_entropy = calc_entropy(url)
    url_length = len(url)
    subdomain_count = get_subdomain_count(url)
    
    # [+] FITUR BARU: MENDETEKSI KATA KUNCI DI PATH
    safe_url = url if str(url).startswith(('http://', 'https://')) else 'http://' + str(url)
    parsed_url = urlparse(safe_url)
    path = parsed_url.path.lower()
    
    path_keyword = 1 if path and any(keyword in path for keyword in PHISHING_KEYWORDS) else 0
    
    # [+] Kembalikan 8 fitur (ketambahan path_keyword)
    return brand_dist, has_ip, bad_tld, has_at, url_entropy, url_length, subdomain_count, path_keyword

# ==============================================================================
# 3. FUNGSI EKSTRAKSI FITUR STRUKTURAL (HTML)
# ==============================================================================
def get_html_features(url, domain):
    ext_form, ext_links, empty_links = 0, 0.0, 0.0 
    
    try:
        headers = {'User-Agent': 'Mozilla/5.0'}
        response = requests.get(url, timeout=5, headers=headers)
        
        if response.status_code == 200:
            soup = BeautifulSoup(response.text, 'html.parser')
            
            # A. ext_form
            forms = soup.find_all('form')
            for form in forms:
                action = form.get('action', '').lower()
                if action.startswith('http'):
                    action_domain = tldextract.extract(action).domain
                    if action_domain and action_domain != domain:
                        ext_form = 1
                        break
            
            # B. ext_links & empty_links
            links = soup.find_all('a')
            total_links = len(links)
            if total_links > 0:
                external_count = 0
                empty_count = 0
                for link in links:
                    href = link.get('href', '').strip().lower()
                    if href == '' or href.startswith('#') or href.startswith('javascript:'):
                        empty_count += 1
                    elif href.startswith('http'):
                        link_domain = tldextract.extract(href).domain
                        if link_domain and link_domain != domain:
                            external_count += 1
                
                ext_links = round(external_count / total_links, 4)
                empty_links = round(empty_count / total_links, 4)

    except Exception:
        pass 
        
    return ext_form, ext_links, empty_links

# ==============================================================================
# 4. FUNGSI PEMROSESAN PER BARIS URL
# ==============================================================================
def process_single_url(row):
    url = row['url']
    label = row['label']
    source = row['source']
    
    # [+] Tangkap path_keyword
    brand_dist, has_ip, bad_tld, has_at, url_entropy, url_length, subdomain_count, path_keyword = get_url_features(url)
    
    domain = tldextract.extract(url).domain
    
    ext_form, ext_links, empty_links = get_html_features(url, domain)
    
    return {
        'url': url,
        'label': label,
        'source': source,
        'brand_dist': brand_dist,
        'has_ip': has_ip,
        'bad_tld': bad_tld,
        'has_at': has_at,
        'url_entropy': url_entropy,
        'url_length': url_length,
        'subdomain_count': subdomain_count,
        'path_keyword': path_keyword, # [+] Masukkan ke dictionary
        'ext_form': ext_form,
        'ext_links': ext_links,
        'empty_links': empty_links
    }

# ==============================================================================
# 5. MANAJEMEN MULTITHREADING & CHECKPOINT
# ==============================================================================
def main():
    input_file = os.path.join('data', 'raw', 'filtered_urls.csv')
    output_file = os.path.join('data', 'processed', 'extracted_features.csv')
    
    os.makedirs(os.path.dirname(output_file), exist_ok=True)
    
    print(f"[*] File Input  : {input_file}")
    print(f"[*] File Output : {output_file}\n")
    
    if not os.path.isfile(input_file):
        print(f"[ERROR] File '{input_file}' tidak ditemukan!")
        print("Pastikan Anda menjalankan skrip ini dari root/pangkal project Anda.")
        return

    processed_urls = set()
    file_exists = os.path.isfile(output_file)
    
    if file_exists:
        try:
            existing_df = pd.read_csv(output_file, usecols=['url'])
            processed_urls = set(existing_df['url'].tolist())
            print(f"[*] Melanjutkan proses. Ditemukan {len(processed_urls)} URL yang sudah diekstrak.")
        except Exception:
            pass

    df_input = pd.read_csv(input_file)
    df_todo = df_input[~df_input['url'].isin(processed_urls)]
    
    total_todo = len(df_todo)
    print(f"[*] Total antrean : {total_todo} URL.")
    
    if total_todo == 0:
        print("[!] Semua data telah diekstraksi. Proses Selesai!")
        return

    # [+] Tambahkan path_keyword ke fieldnames
    fieldnames = ['url', 'label', 'source', 'brand_dist', 'has_ip', 'bad_tld', 
                  'has_at', 'url_entropy', 'url_length', 'subdomain_count', 
                  'path_keyword', 'ext_form', 'ext_links', 'empty_links']
                  
    max_threads = 50 
    
    print("\n[>] Memulai proses ekstraksi paralel...")
    
    with open(output_file, 'a', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        if not file_exists:
            writer.writeheader()
            
        with ThreadPoolExecutor(max_workers=max_threads) as executor:
            futures = {executor.submit(process_single_url, row._asdict()): row for row in df_todo.itertuples(index=False)}
            
            counter = 0
            for future in as_completed(futures):
                try:
                    result = future.result()
                    writer.writerow(result)
                    f.flush() 
                    
                    counter += 1
                    if counter % 100 == 0 or counter == total_todo:
                        print(f"[-] Progress: {counter} / {total_todo} URL selesai diproses.")
                        
                except Exception as e:
                    url_gagal = futures[future].url
                    print(f"[ERROR] Eksekusi terhenti pada {url_gagal} : {e}")

    print("\n[+] EKSTRAKSI FITUR SELESAI SELURUHNYA!")
    print(f"[+] Hasil disimpan di: {output_file}")

if __name__ == "__main__":
    main()