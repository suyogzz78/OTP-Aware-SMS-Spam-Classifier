FROM python:3.11-slim



WORKDIR /app

# Copy from python-ml directory (since build context is root)
COPY python-ml/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

RUN python -c "import nltk; nltk.download('punkt'); nltk.download('stopwords')"

COPY python-ml/ml_service.py .
COPY python-ml/vectorizer.pkl .
COPY python-ml/model.pkl .

EXPOSE 5000

CMD ["waitress-serve", "--host=0.0.0.0", "--port=5000", "ml_service:app"]