import email
import json
import os
import joblib
import tldextract
import pandas as pd
import random
from datetime import timedelta

from django.utils import timezone
from django.conf import settings
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import make_password

from rest_framework.decorators import api_view, permission_classes, throttle_classes
from rest_framework.permissions import AllowAny, IsAuthenticated, IsAdminUser
from rest_framework.throttling import AnonRateThrottle, UserRateThrottle
from rest_framework.response import Response
from rest_framework import status

from catboost import CatBoostClassifier

#import login google
from google.oauth2 import id_token
from google.auth.transport import requests as google_requests
from rest_framework_simplejwt.tokens import RefreshToken #menggunakan JWT untuk login

from django.core.cache import cache
from django.core.mail import send_mail

# Import Model dan Serializer Lokal
from .models import UrlCache, UrlFeature, UrlCheck, AuditLog
from .serializers import UserSerializer, UrlCacheSerializer
from .extractor import get_url_features, get_html_features

from datetime import datetime

# Deklarasi User Model Custom Django
User = get_user_model()


# ==========================================
# 2. LOAD MODEL & KONFIGURASI GLOBAL
# ==========================================
# Model diload SATU KALI saat server menyala agar API sangat cepat
MODEL_DIR = os.path.join(settings.BASE_DIR, 'models')

try:
    lgb_model = joblib.load(os.path.join(MODEL_DIR, 'lightgbm_tuned.pkl'))
    cat_model = CatBoostClassifier()
    cat_model.load_model(os.path.join(MODEL_DIR, 'catboost_tuned.cbm'))

    # Baca Rumus Emas
    ensemble_config = {}
    with open(os.path.join(MODEL_DIR, 'ensemble_config.txt'), 'r') as f:
        for line in f:
            key, val = line.strip().split('=')
            ensemble_config[key] = float(val)

    WEIGHT_LGB = ensemble_config.get('WEIGHT_LGB', 0.15)
    WEIGHT_CAT = ensemble_config.get('WEIGHT_CAT', 0.85)
    THRESHOLD = ensemble_config.get('THRESHOLD', 0.50)

    print("✅ [SYSTEM READY]: Model LightGBM & CatBoost berhasil dimuat ke dalam RAM!")

except Exception as e:
    print(f"[!] Peringatan: Gagal memuat model. Pastikan folder 'models/' ada di root. Error: {e}")


# ==========================================
# 3. ENDPOINT PUBLIK (Guest & Member)
# ==========================================

@api_view(['POST'])
@permission_classes([AllowAny])
@throttle_classes([AnonRateThrottle, UserRateThrottle])
def scan_url(request):
    """ Menerima URL, melakukan ekstraksi fitur, memanggil model ML, lalu menyimpan hasilnya """
    try:
        target_url = request.data.get('url', '').strip()
        
        if not target_url:
            return Response({'error': 'URL tidak boleh kosong!'}, status=status.HTTP_400_BAD_REQUEST)
            
        now = timezone.now()
        domain = tldextract.extract(target_url).domain
        
        current_user = request.user if request.user.is_authenticated else None
        checker_type = 'member' if current_user else 'guest'
        
        # 1. Cek Cache Database
        cached_url = UrlCache.objects.filter(url=target_url).first()
        
        if cached_url and cached_url.expires_at > now:
            cached_url.check_count += 1
            cached_url.save()
            
            UrlCheck.objects.create(
                user=current_user,
                url_cache=cached_url,
                checker_type=checker_type,
                ip_address=request.META.get('REMOTE_ADDR', '127.0.0.1')
            )

            AuditLog.objects.create(
            user=current_user,
            role='Member' if current_user else 'Guest',
            ip_address=request.META.get('REMOTE_ADDR', '127.0.0.1'),
            action='SCAN_URL',
            target=target_url,
            detail=f"Melakukan pemindaian URL dengan hasil: {cached_url.verdict}"
        )
            
            return Response({
                'status': 'success',
                'source': 'database_cache',
                'url': cached_url.url,
                'verdict': cached_url.verdict,
                'danger_percentage': round(float(cached_url.ensemble_score) * 100, 2),
            })
            
        # 2. Ekstraksi Live Real-Time
        brand_dist, has_ip, bad_tld, has_at, url_entropy, url_length, subdomain_count, path_keyword = get_url_features(target_url)
        ext_form, ext_links, empty_links = get_html_features(target_url, domain)
        
        feature_cols = ['brand_dist', 'has_ip', 'bad_tld', 'has_at', 'url_entropy', 
                       'url_length', 'subdomain_count', 'path_keyword', 'ext_form', 'ext_links', 'empty_links']
                       
        df_features = pd.DataFrame([[
            brand_dist, has_ip, bad_tld, has_at, url_entropy, 
            url_length, subdomain_count, path_keyword, ext_form, ext_links, empty_links
        ]], columns=feature_cols)
        
        cat_cols = ['has_ip', 'bad_tld', 'has_at', 'ext_form', 'path_keyword']
        for col in cat_cols:
            df_features[col] = df_features[col].astype('category')
            
        # 3. Prediksi Model
        lgb_prob = lgb_model.predict_proba(df_features)[0][1]
        cat_prob = cat_model.predict_proba(df_features)[0][1]
        
        ensemble_score = (WEIGHT_LGB * lgb_prob) + (WEIGHT_CAT * cat_prob)
        verdict = 'Phishing' if ensemble_score >= THRESHOLD else 'Aman'
        
        # 4. Simpan ke Database
        expires = now + timedelta(days=3)
        
        if cached_url:
            cached_url.verdict = verdict
            cached_url.lightgbm_score = lgb_prob
            cached_url.catboost_score = cat_prob
            cached_url.ensemble_score = ensemble_score
            cached_url.expires_at = expires
            cached_url.save()
            UrlFeature.objects.filter(url_cache=cached_url).delete()
            saved_cache = cached_url
        else:
            saved_cache = UrlCache.objects.create(
                url=target_url, domain=domain, verdict=verdict,
                lightgbm_score=lgb_prob, catboost_score=cat_prob,
                ensemble_score=ensemble_score, expires_at=expires
            )
            
        UrlFeature.objects.create(
            url_cache=saved_cache, brand_dist=brand_dist, has_ip=has_ip,
            bad_tld=bad_tld, has_at=has_at, url_entropy=url_entropy,
            url_length=url_length, subdomain_count=subdomain_count, path_keyword=path_keyword,
            ext_form=ext_form, ext_links=ext_links, empty_links=empty_links
        )
        
        UrlCheck.objects.create(
            user=current_user,
            url_cache=saved_cache, 
            checker_type=checker_type, 
            ip_address=request.META.get('REMOTE_ADDR', '127.0.0.1')
        )

        AuditLog.objects.create(
            user=current_user,
            role='Member' if current_user else 'Guest',
            ip_address=request.META.get('REMOTE_ADDR', '127.0.0.1'),
            action='SCAN_URL',
            target=target_url,
            detail=f"Melakukan pemindaian URL dengan hasil: {verdict}"
        )
        
        return Response({
            'status': 'success',
            'source': 'live_scan',
            'url': target_url,
            'verdict': verdict,
            'danger_percentage': round(ensemble_score * 100, 2),
        })
        
    except Exception as e:
        return Response({'error': f'Terjadi kesalahan internal: {str(e)}'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

# [TAMBAHAN BARU]: Endpoint untuk Landing Page
@api_view(['GET'])
@permission_classes([AllowAny])
def get_recent_scans(request):
    """ Menampilkan 5 riwayat pengecekan terakhir secara global untuk publik """
    try:
        # Ambil 5 data paling baru berdasarkan waktu pertama kali discan
        recent_scans = UrlCache.objects.all().order_by('-first_checked')[:5]
        serializer = UrlCacheSerializer(recent_scans, many=True)
        return Response(serializer.data, status=status.HTTP_200_OK)
    except Exception as e:
         return Response({'error': f'Gagal memuat riwayat: {str(e)}'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

# ==========================================
# 4. ENDPOINT AUTENTIKASI (Register & Profile)
# ==========================================

@api_view(['POST'])
@permission_classes([AllowAny])
def register_user(request):
    """ Pendaftaran Member Baru """
    data = request.data
    
    # 1. TANGKAP SEMUA DATA DI AWAL (Agar tidak error NameError)
    username = data.get('username')
    email = data.get('email', '')
    password = data.get('password')
    otp_input = data.get('otp')

    try:
        # 2. CEK USERNAME (Apakah bentrok?)
        if User.objects.filter(username=username).exists():
            return Response({'error': 'Username sudah terpakai!'}, status=status.HTTP_400_BAD_REQUEST)
        
        # 3. CEK EMAIL (Apakah sudah terdaftar?)
        if User.objects.filter(email=email).exists():
            return Response({'error': 'Email ini sudah terdaftar! Silakan gunakan jalur Login.'}, status=status.HTTP_400_BAD_REQUEST)

        # =======================================================
        # 4. GERBANG OTP (Cek dulu sebelum akun dibuat!)
        # =======================================================
        if not otp_input:
            return Response({'error': 'Kode OTP wajib diisi!'}, status=status.HTTP_400_BAD_REQUEST)
        
        # AMBIL OTP DARI RAM UNTUK DICOCOKKAN
        saved_otp = cache.get(f"otp_{email}")

        if not saved_otp:
            return Response({'error': 'Kode OTP telah kedaluwarsa (lewat 5 menit) atau belum meminta OTP.'}, status=status.HTTP_400_BAD_REQUEST)
    
        if saved_otp != otp_input:
            return Response({'error': 'Kode OTP salah! Silakan cek kembali email Anda.'}, status=status.HTTP_400_BAD_REQUEST)
    
        # Hapus OTP dari RAM setelah berhasil lolos verifikasi agar tidak disalahgunakan
        cache.delete(f"otp_{email}")
        
        # =======================================================
        # 4. BUAT AKUN (Dieksekusi HANYA JIKA lolos gerbang OTP di atas)
        # =======================================================
        user = User.objects.create_user(
            username=username,
            email=email,
            password=password
        )
        
        serializer = UserSerializer(user)
        return Response({
            'message': 'Akun berhasil dibuat!', 
            'user': serializer.data
        }, status=status.HTTP_201_CREATED)
        
    except Exception as e:
        return Response({'error': str(e)}, status=status.HTTP_400_BAD_REQUEST)

@api_view(['GET'])
@permission_classes([IsAuthenticated])
def get_user_profile(request):
    """ Cek Identitas JWT yang sedang login """
    user = request.user
    serializer = UserSerializer(user)
    return Response(serializer.data)


# ==========================================
# 5. ENDPOINT MEMBER (Riwayat Pribadi)
# ==========================================

@api_view(['GET', 'DELETE'])
@permission_classes([IsAuthenticated])
def manage_member_history(request):
    """ Menampilkan dan menghapus log scan milik member yang login saja """
    user_history = UrlCheck.objects.select_related('url_cache').filter(user=request.user).order_by('-checked_at')
    
    if request.method == 'GET':
        history_data = []
        for check in user_history:
            history_data.append({
                'id': check.id,
                'url': check.url_cache.url,
                'verdict': check.url_cache.verdict,
                'ensemble_score': check.url_cache.ensemble_score,
                'checked_at': check.checked_at,
            })
        return Response(history_data)

    elif request.method == 'DELETE':
        check_id = request.GET.get('id')
        
        if check_id:
            user_history.filter(id=check_id).delete()
            return Response({'message': 'Satu riwayat berhasil dihapus!'}, status=status.HTTP_200_OK)
        else:
            user_history.delete()
            return Response({'message': 'Seluruh riwayat berhasil dihapus!'}, status=status.HTTP_200_OK)


# ==========================================
# 6. ENDPOINT ADMIN (Akses Spesial)
# ==========================================

@api_view(['GET', 'DELETE']) 
@permission_classes([IsAdminUser])
def get_admin_dashboard(request):
    """ Menampilkan dan menghapus seluruh cache (Global Log) """
    if request.method == 'GET':
        try:
            urls = UrlCache.objects.all().order_by('-first_checked')
            serializer = UrlCacheSerializer(urls, many=True)
            return Response(serializer.data)
        except Exception as e:
            return Response({'error': f'Gagal menarik data dashboard: {str(e)}'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
            
    elif request.method == 'DELETE':
        try:
            cache_id = request.GET.get('id')
            ip = request.META.get('REMOTE_ADDR', '127.0.0.1')
            
            if cache_id:
                # Cari dulu datanya untuk dicatat di log sebelum dihapus
                cache_item = UrlCache.objects.get(id=cache_id)
                target_url = cache_item.url
                cache_item.delete()
                
                # [CCTV]: Catat aksi Hapus 1 Cache
                AuditLog.objects.create(
                    user=request.user, role='Admin', ip_address=ip,
                    action='DELETE_CACHE', target=target_url, detail="Menghapus 1 memori URL dari Cache AI"
                )
                return Response({'message': 'Data URL berhasil dihapus oleh Admin!'}, status=status.HTTP_200_OK)
            else:
                UrlCache.objects.all().delete()
                
                # [CCTV]: Catat aksi Rata Tanah
                AuditLog.objects.create(
                    user=request.user, role='Admin', ip_address=ip,
                    action='CLEAR_ALL_CACHE', target='Semua URL Cache', detail="Mengosongkan seluruh memori AI (Reset Database Cache)"
                )
                return Response({'message': 'Seluruh data cache global berhasil dikosongkan!'}, status=status.HTTP_200_OK)
                
        except UrlCache.DoesNotExist:
            return Response({'error': 'Data tidak ditemukan!'}, status=status.HTTP_404_NOT_FOUND)
        except Exception as e:
            return Response({'error': f'Gagal menghapus data: {str(e)}'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

@api_view(['GET'])
@permission_classes([IsAdminUser])
def get_admin_stats(request):
    """ Rekapitulasi angka untuk Widget Dashboard Admin """
    try:
        total_scanned = UrlCache.objects.count()
        total_phishing = UrlCache.objects.filter(verdict='Phishing').count()
        total_safe = UrlCache.objects.filter(verdict='Aman').count()
        total_users = User.objects.count()

        return Response({
            'total_scanned': total_scanned,
            'total_phishing': total_phishing,
            'total_safe': total_safe,
            'total_users': total_users
        }, status=status.HTTP_200_OK)
        
    except Exception as e:
        return Response({'error': f'Gagal menghitung statistik: {str(e)}'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

@api_view(['GET', 'PUT', 'DELETE'])
@permission_classes([IsAdminUser])
def manage_users(request):
    """ Menampilkan dan mengubah Role pengguna lain (Member <-> Admin) """
    ip = request.META.get('REMOTE_ADDR', '127.0.0.1')
    
    if request.method == 'GET':
        try:
            users = User.objects.all().order_by('-created_at')
            user_list = [{'id': u.id, 'username': u.username, 'email': u.email, 'role': 'Admin' if u.is_staff else 'Member', 'created_at': u.created_at} for u in users]
            return Response(user_list, status=status.HTTP_200_OK)
        except Exception as e:
            return Response({'error': str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

    elif request.method == 'PUT':
        user_id = request.data.get('id')
        new_role = request.data.get('role')

        try:
            target_user = User.objects.get(id=user_id)
            if target_user == request.user:
                return Response({'error': 'Anda tidak bisa mengubah role Anda sendiri!'}, status=status.HTTP_400_BAD_REQUEST)

            target_user.is_staff = target_user.is_superuser = (new_role.lower() == 'admin')
            target_user.save()
            
            # [CCTV]: Catat aksi ubah Role
            AuditLog.objects.create(
                user=request.user, role='Admin', ip_address=ip, action='UPDATE_ROLE', 
                target=target_user.username, detail=f"Mengubah hak akses menjadi {new_role}"
            )
            return Response({'message': f'Akses {target_user.username} berhasil diubah menjadi {new_role}!'}, status=status.HTTP_200_OK)
        except User.DoesNotExist:
            return Response({'error': 'User tidak ditemukan!'}, status=status.HTTP_404_NOT_FOUND)
        
    elif request.method == 'DELETE':
        try:
            user_id = request.GET.get('id')
            if user_id:
                target_user = User.objects.get(id=user_id)
                if target_user == request.user:
                    return Response({'error': 'Anda tidak bisa menghapus akun Anda sendiri!'}, status=status.HTTP_400_BAD_REQUEST)
                
                username_terhapus = target_user.username
                target_user.delete()
                
                # [CCTV]: Catat aksi hapus 1 user
                AuditLog.objects.create(
                    user=request.user, role='Admin', ip_address=ip, action='DELETE_USER', 
                    target=username_terhapus, detail="Menghapus akun pengguna secara permanen"
                )
                return Response({'message': f'User {username_terhapus} berhasil dihapus permanen!'}, status=status.HTTP_200_OK)
            else:
                deleted_count, _ = User.objects.filter(is_superuser=False).delete()
                
                # [CCTV]: Catat aksi hapus massal
                AuditLog.objects.create(
                    user=request.user, role='Admin', ip_address=ip, action='MASS_DELETE_USERS', 
                    target='Semua Member', detail=f"Menghapus {deleted_count} member biasa"
                )
                return Response({'message': f'Pembersihan massal berhasil! {deleted_count} member dihapus.'}, status=status.HTTP_200_OK)
        except Exception as e:
            return Response({'error': f'Gagal menghapus data: {str(e)}'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
        
@api_view(['GET'])
@permission_classes([IsAdminUser])
def get_audit_logs(request):
    """ Menampilkan seluruh catatan Audit Log (CCTV Sistem) ke Dashboard Admin """
    try:
        logs = AuditLog.objects.select_related('user').all().order_by('-created_at')
        log_list = []
        for log in logs:
            log_list.append({
                'id': str(log.id),
                'username': log.user.username if log.user else 'Guest/Anonim',
                'role': log.role,
                'ip_address': log.ip_address,
                'action': log.action,
                'target': log.target,
                'detail': log.detail,
                'created_at': log.created_at
            })
        return Response(log_list, status=status.HTTP_200_OK)
    except Exception as e:
        return Response({'error': str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
        
@api_view(['GET'])
@permission_classes([IsAdminUser])
def get_admin_global_history(request):
    """ Menampilkan seluruh riwayat pengecekan (UrlCheck) beserta nama usernya """
    try:
        # Gunakan select_related agar tidak N+1 query (optimasi database)
        checks = UrlCheck.objects.select_related('user', 'url_cache').all().order_by('-checked_at')
        
        history_data = []
        for check in checks:
            history_data.append({
                'id': check.id,
                'url': check.url_cache.url,
                'verdict': check.url_cache.verdict,
                'score': check.url_cache.ensemble_score,
                'checked_at': check.checked_at,
                'ip_address': check.ip_address,
                # Logika penentuan nama & role
                'username': check.user.username if check.user else 'Anonim',
                'role': 'Admin' if (check.user and check.user.is_staff) else ('Member' if check.user else 'Guest'),
            })
            
        return Response(history_data, status=status.HTTP_200_OK)
    except Exception as e:
        return Response({'error': str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
        
# ==========================================
# 7. ENDPOINT GOOGLE LOGIN (JWT)
# ==========================================

@api_view(['POST'])
@permission_classes([AllowAny])
def google_login(request):
    """ Menerima ID Token Google dari Frontend, memverifikasinya, lalu membuat/mengaktifkan akun user """
    try:
        token = request.data.get('token')
        if not token:
            return Response({'error': 'Token Google wajib disertakan!'}, status=status.HTTP_400_BAD_REQUEST)

        # [!] GANTI DENGAN CLIENT ID YANG ANDA DAPATKAN DARI GOOGLE CLOUD
        GOOGLE_CLIENT_ID = "824517970016-f9kkvm0ikgtat5e0rn47j6kp8jgs1110.apps.googleusercontent.com"

        # Verifikasi token secara aman langsung ke server Google via backend
        idinfo = id_token.verify_oauth2_token(token, google_requests.Request(), GOOGLE_CLIENT_ID)

        # Jika token valid, ambil informasi profil pengguna dari Google
        email = idinfo['email']
            
        # Ambil nama depan sebagai kandidat username
        base_username = idinfo.get('given_name', email.split('@')[0]).replace(" ", "").lower()

        # 1. Cek apakah user dengan email ini sudah ada di database
        user = User.objects.filter(email=email).first()
        created = False

        if not user:
            # 2. Jika user baru, kita harus buatkan username yang UNIK
            username = base_username
            counter = 1
                
            # LOOPING CERDAS: Selama username sudah ada yang pakai, tambahkan angka di belakangnya
            while User.objects.filter(username=username).exists():
                username = f"{base_username}{counter}"
                counter += 1

            # 3. Buat user baru dengan username yang dijamin 100% tidak bentrok
            user = User.objects.create(
                email=email,
                username=username,
                password=make_password(None) # Akun Google tidak butuh password lokal
            )
            created = True

        # Generate token JWT internal kita
        refresh = RefreshToken.for_user(user)

        return Response({
            'status': 'success',
            'message': 'Login Google Berhasil!',
            'access': str(refresh.access_token),
            'refresh': str(refresh),
            'user': {
                'username': user.username,
                'email': user.email,
                'is_new_user': created,
                'is_admin': user.is_superuser
            }
        }, status=status.HTTP_200_OK)

    except ValueError:
        # Pemicu jika token dimanipulasi atau kedaluwarsa
        return Response({'error': 'Token Google tidak valid atau telah kedaluwarsa!'}, status=status.HTTP_400_BAD_REQUEST)
    except Exception as e:
        return Response({'error': f'Terjadi kesalahan internal: {str(e)}'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
    

# ==========================================
# 8. ENDPOINT OTP EMAIL (Register)
# ==========================================
    
@api_view(['POST'])
@permission_classes([AllowAny])
def send_otp(request):
    """ Menerima email dari frontend dan mengirimkan kode OTP 6-digit """
    email = request.data.get('email')
    
    if not email:
        return Response({'error': 'Email wajib disertakan!'}, status=status.HTTP_400_BAD_REQUEST)

    # Pastikan email belum terdaftar
    if User.objects.filter(email=email).exists():
        return Response({'error': 'Email ini sudah terdaftar. Silakan login atau gunakan email lain.'}, status=status.HTTP_400_BAD_REQUEST)

    # 1. Generate 6-digit angka acak
    otp_code = str(random.randint(100000, 999999))

    # 2. Simpan OTP di Cache RAM Django selama 5 menit (300 detik)
    cache.set(f"otp_{email}", otp_code, timeout=300)

    # 3. Kirim ke email asli
    try:
        send_mail(
            subject='🔒 Kode Verifikasi DetecShing',
            message=f'Halo!\n\nTerima kasih telah mendaftar di DetecShing.\nKode OTP Anda adalah: {otp_code}\n\nKode ini akan hangus dalam 5 menit. Jangan berikan kode ini kepada siapapun.',
            from_email=settings.EMAIL_HOST_USER, 
            recipient_list=[email],
            fail_silently=False,
        )
        return Response({'message': 'Kode OTP berhasil dikirim! Silakan periksa kotak masuk/spam email Anda.'}, status=status.HTTP_200_OK)
    except Exception as e:
        return Response({'error': f'Gagal mengirim email SMTP: {str(e)}'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
    
# ==========================================
# 9. ENDPOINT LUPA PASSWORD
# ==========================================

@api_view(['POST'])
@permission_classes([AllowAny])
def request_password_reset(request):
    """ Minta OTP untuk reset password """
    email = request.data.get('email')
    
    if not email:
        return Response({'error': 'Email wajib disertakan!'}, status=status.HTTP_400_BAD_REQUEST)

    # Pastikan email memang terdaftar di sistem kita
    user = User.objects.filter(email=email).first()
    if not user:
        return Response({'error': 'Email ini tidak terdaftar di sistem kami.'}, status=status.HTTP_404_NOT_FOUND)

    # 1. Generate 6-digit angka acak
    otp_code = str(random.randint(100000, 999999))

    # 2. Simpan OTP di Cache RAM (Beri nama key yang berbeda dengan OTP pendaftaran)
    cache.set(f"reset_otp_{email}", otp_code, timeout=300)

    # 3. Kirim ke email
    try:
        # BIKIN VARIABEL WAKTU DI SINI (Contoh hasil: 14:30:15)
        waktu_sekarang = datetime.now().strftime("%H:%M:%S")
        
        send_mail(
            # UBAH BAGIAN SUBJECT MENJADI SEPERTI INI (Pakai f-string dan variabel waktu)
            subject=f'🔑 Reset Password DetecShing [{waktu_sekarang}]',
            message=f'Halo {user.username},\n\nSeseorang (semoga saja Anda) telah meminta untuk mengatur ulang kata sandi akun DetecShing Anda.\n\nKode OTP Anda adalah: {otp_code}\n\nKode ini akan hangus dalam 5 menit. Jika Anda tidak merasa meminta reset password, abaikan email ini.',
            from_email=settings.EMAIL_HOST_USER, 
            recipient_list=[email],
            fail_silently=False,
        )
        return Response({'message': 'Kode OTP untuk reset password telah dikirim!'}, status=status.HTTP_200_OK)
    except Exception as e:
        return Response({'error': f'Gagal mengirim email: {str(e)}'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


@api_view(['POST'])
@permission_classes([AllowAny])
def confirm_password_reset(request):
    """ Verifikasi OTP dan simpan password baru """
    email = request.data.get('email')
    otp_input = request.data.get('otp')
    new_password = request.data.get('new_password')

    if not all([email, otp_input, new_password]):
        return Response({'error': 'Email, OTP, dan Password Baru wajib diisi!'}, status=status.HTTP_400_BAD_REQUEST)

    # AMBIL OTP DARI RAM
    saved_otp = cache.get(f"reset_otp_{email}")

    if not saved_otp:
        return Response({'error': 'Kode OTP telah kedaluwarsa atau belum meminta OTP.'}, status=status.HTTP_400_BAD_REQUEST)
    
    if saved_otp != otp_input:
        return Response({'error': 'Kode OTP salah!'}, status=status.HTTP_400_BAD_REQUEST)

    # JIKA LULUS, GANTI PASSWORDNYA
    try:
        user = User.objects.get(email=email)
        user.set_password(new_password) # Fungsi bawaan Django untuk enkripsi password baru
        user.save()

        # Hapus OTP dari RAM agar tidak bisa dipakai ulang
        cache.delete(f"reset_otp_{email}")

        return Response({'message': 'Password berhasil diubah! Silakan login dengan password baru Anda.'}, status=status.HTTP_200_OK)
    except User.DoesNotExist:
        return Response({'error': 'User tidak ditemukan.'}, status=status.HTTP_404_NOT_FOUND)
    except Exception as e:
        return Response({'error': str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
    
# ==========================================
# 10. ENDPOINT LOGIN MANUAL (CUSTOM VIA EMAIL)
# ==========================================

@api_view(['POST'])
@permission_classes([AllowAny])
def custom_login(request):
    """ Memproses login manual menggunakan Email (bukan Username) """
    email = request.data.get('email')
    password = request.data.get('password')

    if not email or not password:
        return Response({'error': 'Email dan password wajib diisi!'}, status=status.HTTP_400_BAD_REQUEST)

    # 1. Cari user berdasarkan email
    user = User.objects.filter(email=email).first()

    if user is None:
        return Response({'error': 'Email tidak terdaftar di sistem!'}, status=status.HTTP_404_NOT_FOUND)

    # 2. Cek apakah passwordnya cocok?
    if not user.check_password(password):
        return Response({'error': 'Password salah! Silakan coba lagi.'}, status=status.HTTP_401_UNAUTHORIZED)

    # 3. Jika cocok, Cetak Tiket JWT!
    refresh = RefreshToken.for_user(user)

    return Response({
        'status': 'success',
        'message': 'Login berhasil!',
        'access': str(refresh.access_token),
        'refresh': str(refresh),
        'user': {
            'username': user.username,
            'email': user.email,
            'is_admin': user.is_superuser
        }
    }, status=status.HTTP_200_OK)

@api_view(['GET'])
@permission_classes([IsAuthenticated])
def get_member_history_detail(request, pk):
    """ 
    Menampilkan detail bedah AI (LightGBM & CatBoost) dan indikator 
    hasil ekstraksi web scraping untuk satu riwayat spesifik milik member.
    """
    try:
        # 1. Cari riwayat cek (UrlCheck) milik user yang sedang login berdasarkan UUID (pk)
        # Menggunakan select_related agar irit query ke tabel url_cache
        url_check = UrlCheck.objects.select_related('url_cache').get(id=pk, user=request.user)
        cache_data = url_check.url_cache
        
        # 2. Ambil data fitur hasil scraping dari tabel UrlFeature
        features = UrlFeature.objects.filter(url_cache=cache_data).first()
        
        # 3. Terjemahkan angka logik ke dalam bahasa manusia (Indikator Explainable AI)
        indicators = []
        if features:
            if features.bad_tld == 1: 
                indicators.append("Menggunakan ekstensi TLD non-populer (gratis/murah).")
            if features.has_ip == 1: 
                indicators.append("Menggunakan format alamat IP (bukan nama domain).")
            if features.has_at == 1: 
                indicators.append("Terdapat penyisipan karakter '@' pada URL.")
            if features.ext_form == 1: 
                indicators.append("Terdapat formulir yang mengirim data ke domain eksternal.")
            if features.brand_dist == 0: 
                indicators.append("Domain teridentifikasi cocok (exact match) dengan nama brand e-commerce resmi.")
            elif features.brand_dist > 0 and features.brand_dist < 5: 
                indicators.append("Struktur domain memiliki kemiripan (typo) dengan nama brand besar.")
            if float(features.empty_links) > 0.5: 
                indicators.append(f"{round(float(features.empty_links)*100)}% tautan pada halaman berstatus kosong/mati.")
            if float(features.ext_links) > 0.5: 
                indicators.append(f"{round(float(features.ext_links)*100)}% tautan mengarah keluar situs (eksternal).")
            if features.path_keyword > 0: 
                indicators.append(f"Ditemukan {features.path_keyword} kata kunci sensitif (login/verifikasi) pada jalur URL.")
            if features.subdomain_count > 2: 
                indicators.append("Situs memiliki lebih dari 2 tingkatan subdomain.")

        # Default jika tidak ada trigger sama sekali
        if not indicators:
            indicators.append("Tidak terdeteksi anomali leksikal atau HTML yang mencolok.")

        # 4. Susun JSON sesuai dengan interface di Frontend Next.js kita
        response_data = {
            'url': cache_data.url,
            'domain': cache_data.domain,
            'verdict': cache_data.verdict,
            'lightgbm_score': cache_data.lightgbm_score,
            'catboost_score': cache_data.catboost_score,
            'ensemble_score': cache_data.ensemble_score,
            'first_checked': cache_data.first_checked,
            'check_count': cache_data.check_count,
            'indicators': indicators
        }
        
        return Response({'data': response_data}, status=status.HTTP_200_OK)
        
    except UrlCheck.DoesNotExist:
        return Response({'error': 'Riwayat pemindaian tidak ditemukan atau Anda tidak memiliki akses.'}, status=status.HTTP_404_NOT_FOUND)
    except Exception as e:
        return Response({'error': f'Terjadi kesalahan internal: {str(e)}'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
    
@api_view(['GET'])
@permission_classes([IsAdminUser])
def get_admin_history_detail(request, pk):
    """ 
    Menampilkan detail bedah AI khusus Admin.
    Berbeda dengan member, Admin bisa melihat milik SIAPA SAJA (termasuk Guest) tanpa filter request.user.
    """
    try:
        # Hapus filter request.user agar Admin bisa melihat semua ID
        url_check = UrlCheck.objects.select_related('user', 'url_cache').get(id=pk)
        cache_data = url_check.url_cache
        
        # Ambil fitur
        features = UrlFeature.objects.filter(url_cache=cache_data).first()
        
        # Terjemahkan Indikator (Sama persis seperti milik Member)
        indicators = []
        if features:
            if features.bad_tld == 1: indicators.append("Menggunakan ekstensi TLD non-populer (gratis/murah).")
            if features.has_ip == 1: indicators.append("Menggunakan format alamat IP (bukan nama domain).")
            if features.has_at == 1: indicators.append("Terdapat penyisipan karakter '@' pada URL.")
            if features.ext_form == 1: indicators.append("Terdapat formulir yang mengirim data ke domain eksternal.")
            if features.brand_dist == 0: indicators.append("Domain teridentifikasi cocok (exact match) dengan nama brand e-commerce resmi.")
            elif 0 < features.brand_dist < 5: indicators.append("Struktur domain memiliki kemiripan (typo) dengan nama brand besar.")
            if float(features.empty_links) > 0.5: indicators.append(f"{round(float(features.empty_links)*100)}% tautan pada halaman berstatus kosong/mati.")
            if float(features.ext_links) > 0.5: indicators.append(f"{round(float(features.ext_links)*100)}% tautan mengarah keluar situs (eksternal).")
            if features.path_keyword > 0: indicators.append(f"Ditemukan {features.path_keyword} kata kunci sensitif (login/verifikasi) pada jalur URL.")
            if features.subdomain_count > 2: indicators.append("Situs memiliki lebih dari 2 tingkatan subdomain.")

        if not indicators:
            indicators.append("Tidak terdeteksi anomali leksikal atau HTML yang mencolok.")

        response_data = {
            'url': cache_data.url,
            'domain': cache_data.domain,
            'verdict': cache_data.verdict,
            'lightgbm_score': cache_data.lightgbm_score,
            'catboost_score': cache_data.catboost_score,
            'ensemble_score': cache_data.ensemble_score,
            'first_checked': cache_data.first_checked,
            'check_count': cache_data.check_count,
            'indicators': indicators,
            # Tambahan informasi khusus Admin
            'checker_name': url_check.user.username if url_check.user else 'Guest/Anonim',
            'checker_ip': url_check.ip_address,
        }
        
        return Response({'data': response_data}, status=status.HTTP_200_OK)
        
    except UrlCheck.DoesNotExist:
        return Response({'error': 'Data riwayat tidak ditemukan di database.'}, status=status.HTTP_404_NOT_FOUND)
    except Exception as e:
        return Response({'error': f'Terjadi kesalahan internal: {str(e)}'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)