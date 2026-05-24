FROM python:3.9-slim

WORKDIR /app

# Install all dependencies at once
COPY python-ml/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Download NLTK data
RUN python -c "import nltk; nltk.download('punkt'); nltk.download('stopwords')"

# Copy application files
COPY python-ml/ml_service.py .
COPY python-ml/vectorizer.pkl .
COPY python-ml/model.pkl .

EXPOSE 5000

CMD ["waitress-serve", "--host=0.0.0.0", "--port=5000", "ml_service:app"]