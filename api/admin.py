from django.contrib import admin
from .models import User, UrlCache, UrlCheck, UrlFeature, GuestSession, AuditLog

# Membuat tampilan tabel UrlCache lebih rapi di web
@admin.register(UrlCache)
class UrlCacheAdmin(admin.ModelAdmin):
    # 'updated_at' sudah dihapus dari list_display
    list_display = ('url', 'verdict', 'ensemble_score', 'check_count')
    search_fields = ('url',)
    list_filter = ('verdict',)
    # Baris readonly_fields dihapus sepenuhnya

# Mendaftarkan sisa tabel secara standar
admin.site.register(User)
admin.site.register(UrlCheck)
admin.site.register(UrlFeature)
admin.site.register(GuestSession)
admin.site.register(AuditLog)