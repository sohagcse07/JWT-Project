from django.shortcuts import render
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework.exceptions import AuthenticationFailed
from .serializers import UserSerializer
from .models import User
import jwt, datetime
from django.conf import settings

# 🔹 Registration View
class RegisterView(APIView):
    def post(self, request):
        # Validate and create user using serializer
        serializer = UserSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()

        # Return created user data (password is write_only so won't show)
        return Response(serializer.data)


# 🔹 Login View (JWT token set in cookie)
class LoginView(APIView):
    def post(self, request):
        # Get email & password from request
        email = request.data['email']
        password = request.data['password']

        # Check if user exists
        user = User.objects.filter(email=email).first()
        if user is None:
            raise AuthenticationFailed('User not found!')

        # Check if password is correct
        if not user.check_password(password):
            raise AuthenticationFailed('Incorrect password!')

        # Prepare payload for JWT token
        payload = {
            'id': user.id,
            'exp': datetime.datetime.utcnow() + datetime.timedelta(minutes=60),  # Token expiry (1 hour)
            'iat': datetime.datetime.utcnow()  # Token issued time
        }

        # Encode the payload using SECRET_KEY and HS256 algorithm
        token = jwt.encode(payload, settings.SECRET_KEY, algorithm='HS256')

        # Create response object
        response = Response()

        # ✅ Set the token in a cookie (secure, http-only)
        response.set_cookie(
            key='jwt',
            value=token,
            httponly=True  # Makes cookie accessible only by HTTP (not JS)
        )

        # Also return token in response body (optional)
        response.data = {
            'message': 'Login successful',
            'token': token
        }

        return response


# 🔹 Get Current Logged-in User View
class UserView(APIView):
    def get(self, request):
        # 🍪 Get JWT token from cookie
        token = request.COOKIES.get('jwt')

        # If token not found, reject the request
        if not token:
            raise AuthenticationFailed("Unauthenticated")

        try:
            # 🔐 Decode the token using SECRET_KEY
            payload = jwt.decode(token, settings.SECRET_KEY, algorithms=['HS256'])

        except jwt.ExpiredSignatureError:
            raise AuthenticationFailed("Unauthenticated — Token expired")

        except jwt.DecodeError:
            raise AuthenticationFailed("Invalid token")

        # Get user from decoded payload
        user = User.objects.filter(id=payload['id']).first()

        if user is None:
            raise AuthenticationFailed("User not found")

        # Serialize and return the user data
        serializer = UserSerializer(user)
        return Response(serializer.data)


# 🔹 Logout View (Clear the JWT token from browser)
class LogoutView(APIView):
    def post(self, request):
        response = Response()

        # 🍪 Delete the 'jwt' cookie to logout the user
        response.delete_cookie('jwt')

        # Return message
        response.data = {
            'message': 'success'  
        }

        return response
