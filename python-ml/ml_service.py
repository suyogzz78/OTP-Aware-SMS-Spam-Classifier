import flask
from flask import Flask, request, jsonify
from flask_cors import CORS
import joblib
import re
import logging
from typing import Tuple, Dict, Any
from dataclasses import dataclass
import os

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

app = Flask(__name__)
CORS(app)

# ============================================================================
# CONFIGURATION & CONSTANTS
# ============================================================================

MODEL_PATH = "model.pkl"
VECTORIZER_PATH = "vectorizer.pkl"
MIN_MESSAGE_LENGTH = 3
MAX_MESSAGE_LENGTH = 5000
SPAM_CONFIDENCE_THRESHOLD = 0.5

# More flexible OTP pattern for real-world variance
C

@dataclass
class PredictionResult:
    """Data class for prediction results"""
    is_spam: bool
    confidence: float
    prediction: str
    layer: str  # which layer made the decision
    details: Dict[str, Any]

# ============================================================================
# MODEL LOADING & VALIDATION
# ============================================================================

class ModelManager:
    """Manages model loading, caching, and validation"""
    
    def __init__(self):
        self.model = None
        self.vectorizer = None
        self.model_loaded = False
        self.load_models()
    
    def load_models(self):
        """Load and validate models"""
        try:
            if not os.path.exists(VECTORIZER_PATH):
                raise FileNotFoundError(f"Vectorizer file not found: {VECTORIZER_PATH}")
            if not os.path.exists(MODEL_PATH):
                raise FileNotFoundError(f"Model file not found: {MODEL_PATH}")
            
            self.vectorizer = joblib.load(VECTORIZER_PATH)
            self.model = joblib.load(MODEL_PATH)
            
            # Validate model has required attributes
            if not hasattr(self.model, 'predict_proba'):
                raise ValueError("Model must have predict_proba method")
            if not hasattr(self.model, 'classes_'):
                raise ValueError("Model must have classes_ attribute")
            
            logger.info("Models loaded successfully")
            self.model_loaded = True
            
        except Exception as e:
            logger.error(f"Failed to load models: {str(e)}")
            self.model_loaded = False
    
    def is_ready(self) -> bool:
        """Check if models are loaded and ready"""
        return self.model_loaded and self.model is not None and self.vectorizer is not None

model_manager = ModelManager()

# ============================================================================
# OTP DETECTION LAYER
# ============================================================================

class OTPDetector:
    """Detects OTP messages with flexible pattern matching"""
    
    MIN_OTP_CONFIDENCE = 0.7
    
    @staticmethod
    def is_valid_otp(message: str) -> Tuple[bool, float]:
        """
        Check if message is an OTP with confidence score.
        Returns: (is_otp, confidence)
        """
        message_stripped = message.strip()
        
        # Check for OTP pattern
        otp_match = OTP_PATTERN.search(message_stripped)
        if not otp_match:
            return False, 0.0
        
        confidence = 0.6  # Base confidence for OTP match
        
        # Boost confidence if validation keywords found
        if OTP_VALIDATION_PATTERN.search(message_stripped):
            confidence += 0.2
        
        # Boost confidence if common OTP-related keywords present
        otp_keywords = ["verify", "verification", "confirm", "do not share", "valid for"]
        keyword_count = sum(1 for kw in otp_keywords if kw.lower() in message_stripped.lower())
        confidence = min(confidence + (keyword_count * 0.05), 1.0)
        
        return confidence >= OTPDetector.MIN_OTP_CONFIDENCE, confidence

# ============================================================================
# KEYWORD SCORING LAYER
# ============================================================================

class KeywordClassifier:
    
    PROMOTIONAL_KEYWORDS = {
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
        "limited stock", "while stocks last", "price drop", "markdown",
        "rebate", "trial", "sample", "claim now", "unlock", "special pricing",
        "weekend sale", "summer sale", "winter sale"
    }
    
    TRANSACTIONAL_KEYWORDS = {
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
    }
    
    @staticmethod
    def _normalize_score(keyword_score: int, message_length: int) -> float:
        """
        Normalize keyword score by message length to avoid bias.
        Longer messages naturally have more keywords.
        """
        if message_length == 0:
            return 0.0
        
        # Normalize to 0-1 scale: ratio of matching keywords per word
        normalized = keyword_score / (message_length / 10)  # Scale to typical keyword density
        return min(normalized, 1.0)
    
    @classmethod
    def classify(cls, message: str) -> Tuple[str, float, Dict[str, Any]]:
        """
        Classify ham message into promotional/transactional/general.
        Returns: (category, confidence, details)
        """
        msg_lower = message.lower()
        words = msg_lower.split()
        word_count = len(words)
        
        # Count keyword matches
        promo_matches = sum(1 for kw in cls.PROMOTIONAL_KEYWORDS if kw in msg_lower)
        trans_matches = sum(1 for kw in cls.TRANSACTIONAL_KEYWORDS if kw in msg_lower)
        
        # Apply contextual boosters
        if "otp" in msg_lower:
            trans_matches += 3
        if any(kw in msg_lower for kw in ["discount", "sale", "off"]):
            promo_matches += 2
        
        # Normalize by message length
        promo_score = cls._normalize_score(promo_matches, word_count)
        trans_score = cls._normalize_score(trans_matches, word_count)
        
        total = promo_score + trans_score
        
        # Determine category
        if total == 0:
            category = "general"
            confidence = 0.5
        elif promo_score > trans_score:
            category = "promotional"
            confidence = min(promo_score / (total + 0.1), 0.95)
        elif trans_score > promo_score:
            category = "transactional"
            confidence = min(trans_score / (total + 0.1), 0.95)
        else:
            category = "general"
            confidence = 0.5
        
        details = {
            "promo_matches": promo_matches,
            "trans_matches": trans_matches,
            "promo_score": round(promo_score, 3),
            "trans_score": round(trans_score, 3),
            "word_count": word_count
        }
        
        return category, confidence, details



class SpamClassifier:
    """Wraps ML model for spam detection with error handling"""
    
    @staticmethod
    def predict(message: str, vectorizer, model) -> Tuple[bool, float, Dict[str, Any]]:
        """
        Predict if message is spam using ML model.
        Returns: (is_spam, confidence, details)
        """
        try:
            X = vectorizer.transform([message])
            prob = model.predict_proba(X)[0]
            
            # Get spam probability (assuming spam is class 1)
            spam_index = list(model.classes_).index(1)
            spam_prob = float(prob[spam_index])
            
            is_spam = spam_prob > SPAM_CONFIDENCE_THRESHOLD
            
            details = {
                "model_confidence": round(spam_prob, 3),
                "classes": list(model.classes_)
            }
            
            return is_spam, spam_prob, details
            
        except Exception as e:
            logger.error(f"Error in spam classification: {str(e)}")
            raise



class MessageValidator:
    """Validates input messages"""
    
    @staticmethod
    def validate(message: str) -> Tuple[bool, str]:
        """
        Validate message format and length.
        Returns: (is_valid, error_message)
        """
        if not isinstance(message, str):
            return False, "Message must be a string"
        
        message = message.strip()
        
        if len(message) < MIN_MESSAGE_LENGTH:
            return False, f"Message too short (min {MIN_MESSAGE_LENGTH} characters)"
        
        if len(message) > MAX_MESSAGE_LENGTH:
            return False, f"Message too long (max {MAX_MESSAGE_LENGTH} characters)"
        
        return True, ""



def predict_message(message: str) -> PredictionResult:
    """
    Multi-layer prediction pipeline:
    Layer 1: OTP Detection
    Layer 2: Spam/Ham Classification (ML)
    Layer 3: Ham Categorization (Keywords)
    """
    

    is_valid, error_msg = MessageValidator.validate(message)
    if not is_valid:
        logger.warning(f"Invalid message: {error_msg}")
        raise ValueError(error_msg)
    
    logger.info(f"Processing message: {message[:50]}...")
    
    # LAYER 1: OTP Detection
    is_otp, otp_confidence = OTPDetector.is_valid_otp(message)
    if is_otp:
        logger.info("Message detected as OTP")
        return PredictionResult(
            is_spam=False,
            confidence=otp_confidence,
            prediction="otp",
            layer="otp_detection",
            details={"otp_confidence": round(otp_confidence, 3)}
        )
    
    # LAYER 2: Spam/Ham Classification
    if not model_manager.is_ready():
        logger.error("Models not available")
        raise RuntimeError("Spam detection model not loaded")
    
    try:
        is_spam, spam_confidence, spam_details = SpamClassifier.predict(
            message, 
            model_manager.vectorizer, 
            model_manager.model
        )
        
        if is_spam:
            logger.info(f"Message classified as SPAM (confidence: {spam_confidence:.3f})")
            return PredictionResult(
                is_spam=True,
                confidence=spam_confidence,
                prediction="spam",
                layer="spam_classifier",
                details=spam_details
            )
    except Exception as e:
        logger.error(f"Spam classification failed: {str(e)}")
        raise
    
    # LAYER 3: Ham Categorization
    category, category_confidence, category_details = KeywordClassifier.classify(message)
    logger.info(f"HAM message categorized as {category} (confidence: {category_confidence:.3f})")
    
    return PredictionResult(
        is_spam=False,
        confidence=category_confidence,
        prediction=category,
        layer="keyword_classifier",
        details=category_details
    )



@app.route("/predict", methods=["POST"])
def predict():
 
    try:
        data = request.json
        if not data:
            return jsonify({"error": "Request body must be JSON"}), 400
        
        message = data.get("message", "").strip()
        
        if not message:
            return jsonify({"error": "No message provided"}), 400
        
        result = predict_message(message)
        
        return jsonify({
            "is_spam": result.is_spam,
            "confidence": round(result.confidence, 3),
            "prediction": result.prediction,
            "layer": result.layer,
            "details": result.details
        }), 200
        
    except ValueError as e:
        logger.warning(f"Validation error: {str(e)}")
        return jsonify({"error": str(e)}), 400
    except RuntimeError as e:
        logger.error(f"Runtime error: {str(e)}")
        return jsonify({"error": "Service temporarily unavailable"}), 503
    except Exception as e:
        logger.error(f"Unexpected error in /predict: {str(e)}")
        return jsonify({"error": "Internal server error"}), 500


@app.route("/batch_predict", methods=["POST"])
def batch_predict():
    """
    POST /batch_predict
    
    Process multiple messages at once.
    Request body:
    {
        "messages": [
            "Your OTP is 1234",
            "50% off sale today"
        ]
    }
    """
    try:
        data = request.json
        if not data or "messages" not in data:
            return jsonify({"error": "Request must contain 'messages' array"}), 400
        
        messages = data.get("messages", [])
        if not isinstance(messages, list):
            return jsonify({"error": "'messages' must be an array"}), 400
        
        if len(messages) > 100:
            return jsonify({"error": "Maximum 100 messages per request"}), 400
        
        results = []
        for msg in messages:
            try:
                result = predict_message(msg)
                results.append({
                    "message": msg[:100],  # Truncate for response
                    "is_spam": result.is_spam,
                    "confidence": round(result.confidence, 3),
                    "prediction": result.prediction
                })
            except Exception as e:
                results.append({
                    "message": msg[:100],
                    "error": str(e)
                })
        
        return jsonify({"results": results}), 200
        
    except Exception as e:
        logger.error(f"Unexpected error in /batch_predict: {str(e)}")
        return jsonify({"error": "Internal server error"}), 500


@app.route("/health", methods=["GET"])
def health():
    """
    GET /health
    
    Check service health and model status.
    """
    return jsonify({
        "status": "healthy" if model_manager.is_ready() else "degraded",
        "model_loaded": model_manager.is_ready(),
        "version": "2.0"
    }), 200 if model_manager.is_ready() else 503




@app.errorhandler(404)
def not_found(error):
    return jsonify({"error": "Endpoint not found"}), 404


@app.errorhandler(405)
def method_not_allowed(error):
    return jsonify({"error": "Method not allowed"}), 405


@app.errorhandler(500)
def internal_error(error):
    logger.error(f"Internal server error: {str(error)}")
    return jsonify({"error": "Internal server error"}), 500



if __name__ == "__main__":
    logger.info("Starting Spam Detection API v2.0")
    if not model_manager.is_ready():
        logger.warning("Models failed to load. API will be in degraded mode.")
    app.run(host="0.0.0.0", port=5000, debug=False)