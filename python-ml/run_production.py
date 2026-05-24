from waitress import serve
from ml_service import app
import os

if __name__ == "__main__":
    print("=" * 60)
    print("SPAM DETECTION API - PRODUCTION MODE")
    print("=" * 60)
    print(f"Server: http://0.0.0.0:5000")
    print(f"Threads: 4")
    print(f"Health: http://localhost:5000/health")
    print(f"Predict: POST http://localhost:5000/predict")
    print(f"Batch: POST http://localhost:5000/batch_predict")
    print("=" * 60)
    
    serve(
        app,
        host='0.0.0.0',
        port=5000,
        threads=4,
        connection_limit=1000,
        channel_timeout=120
    )