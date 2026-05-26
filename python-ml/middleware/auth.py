# python-ml/middleware/auth.py
import jwt
import os
from functools import wraps
from flask import request, jsonify
from dotenv import load_dotenv

# Load .env file (for local development)
load_dotenv()

# Get secret from environment (same as Node.js!)
ACCESS_SECRET = os.environ.get("ACCESS_SECRET")

def verify_token(token):
    try:
        payload = jwt.decode(token, ACCESS_SECRET, algorithms=['HS256'])
        return payload
    except:
        return None

def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get('Authorization')
        
        if not auth_header:
            return jsonify({"error": "Access token required"}), 401
        
        token = auth_header.split(' ')[1]
        user = verify_token(token)
        
        if not user:
            return jsonify({"error": "Invalid or expired token"}), 401
        
        request.user = user
        return f(*args, **kwargs)
    return decorated