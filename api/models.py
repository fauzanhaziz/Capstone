import uuid
from django.db import models
from django.contrib.auth.models import AbstractBaseUser, BaseUserManager, PermissionsMixin

# ==========================================
# 1. TABEL PENGGUNA (CUSTOM SESUAI ERD BAB 3)
# ==========================================
class CustomUserManager(BaseUserManager):
    def create_user(self, username, email, password=None, **extra_fields):
        if not email:
            raise ValueError('Email wajib diisi')
        email = self.normalize_email(email)
        user = self.model(username=username, email=email, **extra_fields)
        user.set_password(password) # Ini otomatis melakukan fungsi password_hash!
        user.save(using=self._db)
        return user

    def create_superuser(self, username, email, password=None, **extra_fields):
        extra_fields.setdefault('is_staff', True)
        extra_fields.setdefault('is_superuser', True)
        extra_fields.setdefault('role', 'admin') # Otomatis set role admin
        return self.create_user(username, email, password, **extra_fields)

class User(AbstractBaseUser, PermissionsMixin):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    username = models.CharField(max_length=50, unique=True)
    email = models.EmailField(max_length=100, unique=True)
    # Kolom 'password' otomatis dibuat oleh Django (berisi hash enkripsi)
    role = models.CharField(max_length=10, default='member')
    is_active = models.BooleanField(default=True)
    is_staff = models.BooleanField(default=False) # Wajib ada untuk sistem web
    created_at = models.DateTimeField(auto_now_add=True)
    # Kolom 'last_login' otomatis dibuat oleh Django

    objects = CustomUserManager()

    USERNAME_FIELD = 'username'
    REQUIRED_FIELDS = ['email']

    class Meta:
        db_table = 'users'

class GuestSession(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    session_id = models.CharField(max_length=100, unique=True)
    ip_address = models.CharField(max_length=45)
    user_agent = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField() # Diperbaiki dari varchar menjadi DateTime

    class Meta:
        db_table = 'guest_sessions'

# ==========================================
# 2. TABEL CACHE & FITUR (MACHINE LEARNING)
# ==========================================
class UrlCache(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    url = models.TextField(unique=True)
    domain = models.CharField(max_length=100)
    verdict = models.CharField(max_length=12)
    lightgbm_score = models.DecimalField(max_digits=5, decimal_places=4)
    catboost_score = models.DecimalField(max_digits=5, decimal_places=4)
    ensemble_score = models.DecimalField(max_digits=5, decimal_places=4)
    first_checked = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    check_count = models.IntegerField(default=1)

    class Meta:
        db_table = 'url_cache'

class UrlFeature(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    url_cache = models.ForeignKey(UrlCache, on_delete=models.CASCADE, related_name='features')
    
    brand_dist = models.IntegerField()
    has_ip = models.SmallIntegerField()
    bad_tld = models.SmallIntegerField() 
    has_at = models.SmallIntegerField()
    url_entropy = models.DecimalField(max_digits=6, decimal_places=4)
    url_length = models.IntegerField()
    subdomain_count = models.SmallIntegerField(default=0)
    path_keyword = models.IntegerField(default=0)
    ext_form = models.SmallIntegerField()
    ext_links = models.DecimalField(max_digits=5, decimal_places=4)
    empty_links = models.DecimalField(max_digits=5, decimal_places=4)
    
    extracted_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'url_features'

# ==========================================
# 3. TABEL LOGGING & AUDIT
# ==========================================
class UrlCheck(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    # Nullable karena yang mengecek bisa User terdaftar atau Guest (tanpa login)
    user = models.ForeignKey(User, on_delete=models.CASCADE, null=True, blank=True)
    session = models.ForeignKey(GuestSession, on_delete=models.CASCADE, null=True, blank=True)
    url_cache = models.ForeignKey(UrlCache, on_delete=models.CASCADE)
    
    checker_type = models.CharField(max_length=10)
    checked_at = models.DateTimeField(auto_now_add=True)
    ip_address = models.CharField(max_length=45)

    class Meta:
        db_table = 'url_checks'

class AuditLog(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(User, on_delete=models.CASCADE, null=True, blank=True)
    role = models.CharField(max_length=10, default='Guest')
    ip_address = models.CharField(max_length=45, null=True, blank=True)
    action = models.CharField(max_length=50)
    target = models.CharField(max_length=100)
    detail = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'audit_log'