from flask import Flask, request, jsonify
from flask_cors import CORS
import joblib
import re

app = Flask(__name__)
CORS(app)

# Load the trained model
model = joblib.load("spam_detector.pkl")

# OTP Pattern
OTP_PATTERN = re.compile(
    r"[^:]*:\s*[Yy]our\s+OTP\s+is\s+\d{4,8}\.\s*[Vv]alid\s+for\s+\d+\s+minutes?\s*\.\s*[Dd]o\s+not\s+share",
    re.IGNORECASE
)


def is_valid_otp(message):
    """Check if message matches OTP template"""
    return bool(re.match(OTP_PATTERN, message.strip()))


def classify_promo_trans(message):
    """Keyword-based promotional vs transactional classification"""
    msg_lower = message.lower()

    promotional_keywords = [
        "sale", "discount", "offer", "deal", "promo", "promotion", "buy now",
        "limited time", "hurry", "flash sale", "clearance", "exclusive",
        "special", "free", "coupon", "voucher", "save", "savings", "cheapest",
        "best price", "lowest price", "bargain", "bonus", "reward", "gift",
        "giveaway", "win", "prize", "contest", "lucky draw", "jackpot",
        "instant", "today only", "ending soon", "last chance", "final chance",
        "don’t miss", "new arrival", "launch", "now available", "premium",
        "luxury", "hot deal", "trending", "featured", "recommended",
        "special offer", "seasonal sale", "festive offer", "mega sale",
        "super sale", "bundle", "combo", "buy one get one", "cashback",
        "free shipping", "zero cost", "affordable", "value for money",
        "deal of the day", "act now", "order today", "sign up", "register now",
        "join now", "subscribe", "upgrade", "refer and earn", "extra off",
        "flat off", "percentage off", "10% off", "20% off", "30% off",
        "instant discount", "exclusive offer", "member only", "vip",
        "limited stock", "while stocks last", "price drop", "markdown",
        "rebate", "trial", "sample", "claim now", "unlock", "special pricing",
        "weekend sale", "summer sale", "winter sale"
    ]

    transactional_keywords = [
        "otp", "verification", "verify", "code", "password", "login", "sign in",
        "security", "alert", "notice", "update", "confirmation", "confirmed",
        "successful", "success", "failed", "pending", "processed", "received",
        "sent", "delivered", "shipped", "dispatched", "out for delivery",
        "order placed", "order confirmed", "order number", "invoice", "receipt",
        "bill", "payment", "paid", "charged", "debited", "credited", "refund",
        "transfer", "deposit", "withdrawal", "account", "balance", "statement",
        "bank", "transaction", "reference", "tracking", "tracking number",
        "courier", "delivery", "pickup", "appointment", "reminder", "schedule",
        "booking", "reservation", "ticket", "pass", "subscription active",
        "subscription renewed", "renewal", "expiry", "expired", "due",
        "overdue", "installment", "emi", "loan", "policy", "claim", "support ticket",
        "service request", "maintenance", "scheduled maintenance", "system update",
        "account update", "profile update", "change password", "reset password",
        "two-factor", "authentication", "secure", "authorized", "unauthorized",
        "login attempt", "verification link", "confirm email", "activate account",
        "activation", "approved", "rejected", "processed successfully",
        "transaction completed", "purchase confirmation", "booking confirmation",
        "refund processed", "payment successful", "payment failed",
        "delivery successful", "pickup ready", "service activated",
        "service suspended", "invoice due", "balance low"
    ]

    promo_score = sum(1 for kw in promotional_keywords if kw in msg_lower)
    trans_score = sum(1 for kw in transactional_keywords if kw in msg_lower)

    if "otp" in msg_lower:
        trans_score += 3

    if "discount" in msg_lower or "sale" in msg_lower:
        promo_score += 2

    total = promo_score + trans_score
    if total == 0:
        return "ham", 0.5

    if promo_score > trans_score:
        return "promotional", min(promo_score / total, 0.95)
    elif trans_score > promo_score:
        return "transactional", min(trans_score / total, 0.95)
    else:
        return "ham", 0.5


@app.route("/predict", methods=["POST"])
def predict():
    data = request.json
    message = data.get("message", "")

    if not message:
        return jsonify({"error": "No message provided"}), 400

    # STAGE 1: OTP
    if is_valid_otp(message):
        return jsonify({
            "is_spam": False,
            "confidence": 1.0,
            "prediction": "otp"
        })

    # STAGE 2: Spam
    prob = model.predict_proba([message])[0]
    spam_index = list(model.classes_).index("spam")
    spam_prob = float(prob[spam_index])

    if spam_prob > 0.5:
        return jsonify({
            "is_spam": True,
            "confidence": spam_prob,
            "prediction": "spam"
        })

    # STAGE 3: Promo/Trans
    category, conf = classify_promo_trans(message)

    return jsonify({
        "is_spam": False,
        "confidence": conf,
        "prediction": category
    })


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "healthy"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)