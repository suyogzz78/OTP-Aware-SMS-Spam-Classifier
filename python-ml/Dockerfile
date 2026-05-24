FROM python:3.9-slim

WORKDIR /app

# Copy requirements first
COPY python-ml/requirements.txt .

# 🚀 Force a clean install with exact versions, no cache
RUN pip install --no-cache-dir --force-reinstall \
    numpy==1.23.5 \
    flask==2.3.0 \
    flask-cors==4.0.0 \
    scikit-learn==1.3.0 \
    pandas==2.0.3 \
    nltk==3.8.1 \
    joblib==1.3.0 \
    waitress==2.1.2

# Verify numpy version (this will fail the build if wrong version is installed)
RUN python -c "import numpy; assert numpy.__version__ == '1.23.5', f'Wrong numpy version: {numpy.__version__}'"

# Download NLTK data
RUN python -c "import nltk; nltk.download('punkt'); nltk.download('stopwords')"

# Copy the rest of the app
COPY python-ml/ml_service.py .
COPY python-ml/vectorizer.pkl .
COPY python-ml/model.pkl .

EXPOSE 5000

CMD ["waitress-serve", "--host=0.0.0.0", "--port=5000", "ml_service:app"]