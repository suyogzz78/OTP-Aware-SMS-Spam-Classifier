from flask import Flask, request, jsonify
from flask_cors import CORS
import joblib
import re
import logging
import nltk
from nltk.corpus import stopwords
from nltk.stem.porter import PorterStemmer
import string
import jwt
import os
from functools import wraps
from dotenv import load_dotenv

load_dotenv()

nltk.download("punkt", quiet=True)
nltk.download("stopwords", quiet=True)

app = Flask(__name__)
CORS(app)
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

ACCESS_SECRET = os.environ.get("ACCESS_SECRET")


def verify_token(token):
    if not ACCESS_SECRET:
        logger.error("ACCESS_SECRET not set!")
        return None
    try:
        payload = jwt.decode(token, ACCESS_SECRET, algorithms=["HS256"])
        return payload
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None


def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get("Authorization")

        if not auth_header:
            return (
                jsonify(
                    {
                        "success": False,
                        "error": "Access token required. Please login first.",
                    }
                ),
                401,
            )

        parts = auth_header.split()
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return (
                jsonify(
                    {
                        "success": False,
                        "error": "Invalid authorization header format. Use: Bearer <token>",
                    }
                ),
                401,
            )

        token = parts[1]
        user = verify_token(token)

        if not user:
            return (
                jsonify(
                    {
                        "success": False,
                        "error": "Invalid or expired token. Please refresh or login again.",
                    }
                ),
                401,
            )

        request.user = user
        return f(*args, **kwargs)

    return decorated


ps = PorterStemmer()
STOP_WORDS = set(stopwords.words("english"))


def TransformText(text):
    text = text.lower()
    text = nltk.word_tokenize(text)
    removed_special = [i for i in text if i.isalnum()]
    filtered_words = [
        i
        for i in removed_special
        if i not in STOP_WORDS and i not in string.punctuation
    ]
    stemmed_words = [ps.stem(i) for i in filtered_words]
    return " ".join(stemmed_words)


vectorizer = joblib.load("vectorizer.pkl")
model = joblib.load("model.pkl")

OTP_PATTERNS = [
    re.compile(r'[^:]*:\s*OTP\s+\d{4,8}\s+requested\s+for\s+[^.]*\.\s*[Tt]his\s+code\s+will\s+expire\s+in\s+\d+\s+minutes?', re.IGNORECASE),
    re.compile(r'[^:]*:\s*[Ee]nter\s+\d{4,8}\s+to\s+proceed\s+with\s+[^.]*\.\s*OTP\s+valid\s+for\s+\d+\s+minutes?', re.IGNORECASE),
    re.compile(r'[^:]*:\s*[Yy]our\s+secure\s+code\s+for\s+[^.]*\s+is\s+\d{4,8}\.\s*[Pp]lease\s+use\s+it\s+within\s+\d+\s+minutes?', re.IGNORECASE),
    re.compile(r'[^:]*:\s*[Uu]se\s+verification\s+code\s+\d{4,8}\s+for\s+[^.]*\.\s*[Dd]o\s+not\s+share\s+this\s+code\s+with\s+anyone', re.IGNORECASE),
    re.compile(r'[^:]*:\s*[Aa]uthentication\s+code\s+\d{4,8}\s+generated\s+for\s+[^.]*\.\s*[Ee]xpires\s+in\s+\d+\s+minutes?', re.IGNORECASE),
    re.compile(r'[^:]*:\s*[Cc]onfirm\s+[^.]*\s+using\s+OTP\s+\d{4,8}\.\s*[Tt]his\s+code\s+remains\s+valid\s+for\s+\d+\s+minutes?', re.IGNORECASE),
    re.compile(r'[^:]*:\s*[Yy]our\s+one-time\s+password\s+for\s+[^.]*\s+is\s+\d{4,8}\.\s*[Kk]eep\s+this\s+code\s+confidential', re.IGNORECASE),
    re.compile(r'[^:]*:\s*[Uu]se\s+OTP\s+\d{4,8}\s+to\s+verify\s+[^.]*\.\s*[Vv]alid\s+for\s+\d+\s+minutes?\s+only', re.IGNORECASE),
    re.compile(r'[^:]*:\s*[Ss]ecurity\s+code\s+\d{4,8}\s+issued\s+for\s+[^.]*\.\s*[Pp]lease\s+do\s+not\s+share\s+this\s+OTP', re.IGNORECASE),
    re.compile(r'[^:]*:\s*[Yy]our\s+OTP\s+for\s+[^.]*\s+is\s+\d{4,8}\.\s*[Ii]f\s+you\s+did\s+not\s+request\s+this,\s+please\s+ignore\s+this\s+message', re.IGNORECASE),
    re.compile(r'[^:]*:\s*[Yy]our\s+OTP\s+is\s+\d{4,8}\.\s*[Vv]alid\s+for\s+\d+\s+minutes?\s*\.\s*[Dd]o\s+not\s+share\s+this\s+code', re.IGNORECASE),
]


def is_otp(message):
    for pattern in OTP_PATTERNS:
        if pattern.search(message):
            return True
    return False


SPAM_PATTERNS = [
    "your account has been",
    "surendra",
    "click this link",
    "go to this url",
    "suspended",
    "hacked",
    "verify your account",
    "limited time",
    "act now",
    "urgent action required",
]

SUSPICIOUS_DOMAINS = [
    "connectips.com",
    "connectips.app",
    "bit.ly",
    "tinyurl.com",
    "free-",
    "-offer",
    "-win",
]


def is_rule_based_spam(message):
    msg_lower = message.lower()

    has_spam_pattern = any(pattern in msg_lower for pattern in SPAM_PATTERNS)
    has_suspicious_url = any(domain in msg_lower for domain in SUSPICIOUS_DOMAINS)
    has_url = "http" in msg_lower or "www." in msg_lower
    has_urgency = "hacked" in msg_lower or "suspended" in msg_lower

    if has_url and has_urgency:
        return True
    if has_spam_pattern and has_suspicious_url:
        return True

    return False


PROMO_KEYWORDS = {
    "sale", "discount", "offer", "deal", "promo", "promotion", "buy now",
    "limited time", "hurry", "flash sale", "clearance", "exclusive",
    "special", "free", "coupon", "voucher", "save", "savings", "cheapest",
    "best price", "lowest price", "bargain", "bonus", "reward", "gift",
    "giveaway", "win", "prize", "contest", "lucky draw", "jackpot",
    "instant", "today only", "ending soon", "last chance", "final chance",
    "don't miss", "new arrival", "launch", "now available", "premium",
    "luxury", "hot deal", "trending", "featured", "recommended",
    "special offer", "seasonal sale", "festive offer", "mega sale",
    "super sale", "bundle", "combo", "buy one get one", "cashback",
    "free shipping", "zero cost", "affordable", "value for money",
    "deal of the day", "act now", "order today", "sign up", "register now",
    "join now", "subscribe", "upgrade", "refer and earn", "extra off",
    "flat off", "percentage off", "10% off", "20% off", "30% off",
    "instant discount", "exclusive offer", "member only", "vip",
    "limited stock", "while stocks last", "price drop", "markdown", "rebate",
    "trial", "sample", "claim now", "unlock", "special pricing",
    "weekend sale", "summer sale", "winter sale",
}

TRANS_KEYWORDS = {
    "otp", "verification", "verify", "code", "password", "login", "sign in",
    "security", "alert", "confirmation", "confirmed", "successful", "success",
    "failed", "pending", "processed", "received", "sent", "delivered", "shipped",
    "dispatched", "out for delivery", "order placed", "order confirmed", "order number",
    "invoice", "receipt", "bill", "payment", "paid", "charged", "debited", "credited",
    "refund", "transfer", "deposit", "withdrawal", "account", "balance", "statement",
    "bank", "transaction", "reference", "tracking", "tracking number", "courier",
    "delivery", "pickup", "appointment", "reminder", "schedule", "booking",
    "reservation", "ticket", "pass", "subscription active", "subscription renewed",
    "renewal", "expiry", "expired", "due", "overdue", "installment", "emi", "loan",
    "policy", "claim", "support ticket", "service request", "maintenance",
    "scheduled maintenance", "system update", "account update", "profile update",
    "change password", "reset password", "two-factor", "authentication", "secure",
    "authorized", "unauthorized", "login attempt", "verification link",
    "confirm email", "activate account", "activation", "approved", "rejected",
    "processed successfully", "transaction completed", "purchase confirmation",
    "booking confirmation", "refund processed", "payment successful", "payment failed",
    "delivery successful", "pickup ready", "service activated", "service suspended",
    "invoice due", "balance low"
    # REMOVED: "notice", "update", "alert" - these were too generic
}


def classify_ham(message):
    msg_lower = message.lower()
    words = msg_lower.split()
    word_count = len(words)

    promo_matches = sum(1 for kw in PROMO_KEYWORDS if kw in msg_lower)
    trans_matches = sum(1 for kw in TRANS_KEYWORDS if kw in msg_lower)

    if "otp" in msg_lower:
        trans_matches += 3
    if any(kw in msg_lower for kw in ["discount", "sale", "off"]):
        promo_matches += 2

    if word_count == 0:
        return "ham", 0.5

    promo_score = min(promo_matches / (word_count / 10), 1.0)
    trans_score = min(trans_matches / (word_count / 10), 1.0)

    total = promo_score + trans_score

    if total == 0:
        return "ham", 0.5
    elif promo_score > trans_score:
        confidence = min(promo_score / total, 0.95)
        return "promotional", confidence
    elif trans_score > promo_score:
        confidence = min(trans_score / total, 0.95)
        return "transactional", confidence
    else:
        return "ham", 0.5


def is_spam(message):
    cleaned = TransformText(message)
    X = vectorizer.transform([cleaned])
    prob = model.predict_proba(X)[0]
    spam_index = list(model.classes_).index(1)
    spam_prob = float(prob[spam_index])
    return spam_prob > 0.6, spam_prob


@app.route("/predict", methods=["POST"])
@require_auth
def predict():
    try:
        message = request.json.get("message", "").strip()
        if not message:
            return jsonify({"error": "No message provided"}), 400

        if is_otp(message):
            return jsonify({"is_spam": False, "confidence": 1.0, "prediction": "otp"})

        if is_rule_based_spam(message):
            return jsonify(
                {"is_spam": True, "confidence": 1.0, "prediction": "spam"}
            )

        is_spam_msg, spam_conf = is_spam(message)
        if is_spam_msg:
            return jsonify(
                {"is_spam": True, "confidence": spam_conf, "prediction": "spam"}
            )

        category, conf = classify_ham(message)
        return jsonify({"is_spam": False, "confidence": conf, "prediction": category})

    except Exception as e:
        logger.error(f"Error: {str(e)}")
        return jsonify({"error": "Internal server error"}), 500


@app.route("/batch_predict", methods=["POST"])
@require_auth
def batch_predict():
    try:
        data = request.json
        if not data or "messages" not in data:
            return jsonify({"error": "Request must contain messages array"}), 400

        messages = data.get("messages", [])

        if not isinstance(messages, list):
            return jsonify({"error": "'messages' must be an array"}), 400

        if len(messages) > 100:
            return jsonify({"error": "Maximum 100 messages per request"}), 400

        results = []
        for msg in messages:
            try:
                if is_otp(msg):
                    results.append(
                        {
                            "message": msg[:100],
                            "is_spam": False,
                            "confidence": 1.0,
                            "prediction": "otp",
                        }
                    )
                elif is_rule_based_spam(msg):
                    results.append(
                        {
                            "message": msg[:100],
                            "is_spam": True,
                            "confidence": 1.0,
                            "prediction": "spam",
                        }
                    )
                else:
                    is_spam_msg, spam_conf = is_spam(msg)
                    if is_spam_msg:
                        results.append(
                            {
                                "message": msg[:100],
                                "is_spam": True,
                                "confidence": round(spam_conf, 3),
                                "prediction": "spam",
                            }
                        )
                    else:
                        category, conf = classify_ham(msg)
                        results.append(
                            {
                                "message": msg[:100],
                                "is_spam": False,
                                "confidence": round(conf, 3),
                                "prediction": category,
                            }
                        )
            except Exception as e:
                results.append({"message": msg[:100], "error": str(e)})

        return jsonify({"results": results}), 200

    except Exception as e:
        logger.error(f"Batch error: {str(e)}")
        return jsonify({"error": "Internal server error"}), 500


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "healthy"})


if __name__ == "__main__":
    logger.info("Starting Spam Detection API with Waitress")
    from waitress import serve

    serve(app, host="0.0.0.0", port=5000)
