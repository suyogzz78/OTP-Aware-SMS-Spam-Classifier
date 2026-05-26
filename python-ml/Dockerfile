FROM python:3.10-slim

WORKDIR /app

COPY python-ml/requirements.txt .

RUN pip install --no-cache-dir numpy==1.23.5
RUN pip install --no-cache-dir regex==2024.11.6
RUN pip install --no-cache-dir -r requirements.txt

RUN python -c "import nltk; nltk.download('punkt'); nltk.download('stopwords')"

COPY python-ml/ml_service.py .
COPY python-ml/vectorizer.pkl .
COPY python-ml/model.pkl .

EXPOSE 5000

CMD ["python", "ml_service.py"]