FROM python:3.9-slim

WORKDIR /app

COPY python-ml/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

RUN python -c "import nltk; nltk.download('punkt'); nltk.download('stopwords')"

COPY python-ml/ml_service.py .
COPY python-ml/vectorizer.pkl .
COPY python-ml/model.pkl .

EXPOSE 5000

CMD ["python", "-c", "from ml_service import app; from waitress import serve; serve(app, host='0.0.0.0', port=5000)"]