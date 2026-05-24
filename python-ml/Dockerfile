FROM python:3.9-slim

WORKDIR /app

# 1. Install everything except numpy first
COPY python-ml/requirements.txt .
RUN pip install --no-cache-dir \
    --no-deps \
    flask==2.3.0 \
    flask-cors==4.0.0 \
    scikit-learn==1.3.0 \
    pandas==2.0.3 \
    nltk==3.8.1 \
    joblib==1.3.0 \
    waitress==2.1.2

# 2. Install numpy separately and block upgrades
RUN pip install --no-cache-dir --force-reinstall --ignore-installed numpy==1.23.5

# 3. Verify numpy version
RUN python -c "import numpy; assert numpy.__version__ == '1.23.5', f'Wrong numpy version: {numpy.__version__}'"

RUN python -c "import nltk; nltk.download('punkt'); nltk.download('stopwords')"

COPY python-ml/ml_service.py .
COPY python-ml/vectorizer.pkl .
COPY python-ml/model.pkl .

EXPOSE 5000

CMD ["waitress-serve", "--host=0.0.0.0", "--port=5000", "ml_service:app"]