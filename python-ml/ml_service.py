from flask import Flask, request, jsonify
from flask_cors import CORS
import joblib
import re

app = Flask(__name__)
CORS(app)

# Load your existing spam model
model = joblib.load('spam_detector.pkl')

# Format: {ANY_COMPANY}: Your OTP is {otp}. Valid for {expiry} minutes. Do not share this code with anyone.
OTP_PATTERN = r'^[^:]+: Your OTP is \d{4,8}\. Valid for \d+ minutes\. Do not share this code with anyone\.$'

def is_valid_otp(message):
    """Check if message matches OTP template (any company name)"""
    return bool(re.match(OTP_PATTERN, message.strip()))

@app.route('/predict', methods=['POST'])
def predict():
    data = request.json
    message = data.get('message', '')
    
    if not message:
        return jsonify({'error': 'No message provided'}), 400
    # checking if the type is otp or not
    
    if is_valid_otp(message):
        return jsonify({
            'is_spam': False,
            'confidence': 1.0,
            'prediction': 'otp',
            'type': 'otp',
            'message': 'Valid OTP message'
        })
    
    # STEP 2: If not OTP, use your existing spam model
    prob = model.predict_proba([message])[0]
    spam_prob = float(prob[1])
    is_spam = spam_prob > 0.5
    
    return jsonify({
        'is_spam': is_spam,
        'confidence': spam_prob if is_spam else 1 - spam_prob,
        'prediction': 'spam' if is_spam else 'ham',
        'type': 'spam_check'
    })

@app.route('/health', methods=['GET'])
def health():
    return jsonify({'status': 'healthy', 'model_loaded': True})

if __name__ == '__main__':

    app.run(host='0.0.0.0', port=5000, debug=False)