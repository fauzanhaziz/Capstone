from rest_framework import serializers
from django.contrib.auth import get_user_model
from .models import UrlCache

User = get_user_model()

class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ('id', 'username', 'email', 'role', 'is_staff')

# 2. Mengubah riwayat URL menjadi JSON (Untuk Dashboard)
class UrlCacheSerializer(serializers.ModelSerializer):
    class Meta:
        model = UrlCache
        fields = '__all__'