from django.urls import path
from . import views

# Import fungsi bawaan untuk Login dan Perpanjang Tiket (Refresh Token)
from rest_framework_simplejwt.views import TokenObtainPairView, TokenRefreshView

urlpatterns = [
    # --- Rute Autentikasi ---
    path('register/', views.register_user, name='register'),
    path('login/', views.custom_login, name='login'),
    path('token/refresh/', TokenRefreshView.as_view(), name='token_refresh'),
    path('profile/', views.get_user_profile, name='profile'),
    
    # --- Rute Pemindaian URL ---
    path('scan/', views.scan_url, name='scan_url'),
    
    # --- Rute History Member ---
    path('history/', views.manage_member_history, name='member_history'),
    path('history/detail/<uuid:pk>/', views.get_member_history_detail, name='history-detail'),
    
    # --- Rute Dashboard Admin ---
    path('admin/urls/', views.get_admin_dashboard, name='admin_urls'),
    path('admin/stats/', views.get_admin_stats, name='admin_stats'),
    path('admin/users/', views.manage_users, name='admin_users'),
    path('admin/history/', views.get_admin_global_history, name='admin_global_history'),
    path('admin/audit-logs/', views.get_audit_logs, name='admin_audit_logs'),
    path('admin/history/<uuid:pk>/', views.get_admin_history_detail, name='admin_history_detail'),    

    # --- Rute Tambahan ---
    path('recent-scans/', views.get_recent_scans, name='recent_scans'),

    # --- Rute login dengan Google OAuth2 ---
    path('google-login/', views.google_login, name='google_login'),

    # --- Rute OTP Email (Register) ---
    path('send-otp/', views.send_otp, name='send_otp'),

    # --- Rute Lupa Password ---
    path('password-reset/request/', views.request_password_reset, name='request_password_reset'),
    path('password-reset/confirm/', views.confirm_password_reset, name='confirm_password_reset'),
]