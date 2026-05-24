FROM python:3.10-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends gcc && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

RUN python -c "import nltk; nltk.download('punkt'); nltk.download('stopwords')"

COPY ml_service.py .
COPY vectorizer.pkl .
COPY model.pkl .

EXPOSE 5000

CMD ["waitress-serve", "--host=0.0.0.0", "--port=5000", "ml_service:app"]