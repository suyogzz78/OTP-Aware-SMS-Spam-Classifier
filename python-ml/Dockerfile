FROM python:3.9-slim

WORKDIR /app

COPY python-ml/requirements.txt .

# Install compatible versions - install numpy first with scikit-learn compatible version
RUN pip install --no-cache-dir numpy==1.23.5
RUN pip install --no-cache-dir -r requirements.txt

# Download NLTK data after all dependencies are installed
RUN python -c "import nltk; nltk.download('punkt'); nltk.download('stopwords')"

COPY python-ml/ml_service.py .
COPY python-ml/vectorizer.pkl .
COPY python-ml/model.pkl .

EXPOSE 5000

CMD ["python", "ml_service.py"]