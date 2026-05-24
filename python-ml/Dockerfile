FROM tiangolo/uvicorn-gunicorn-fastapi:python3.9

WORKDIR /app

# Copy requirements and install
COPY python-ml/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Download NLTK data
RUN python -c "import nltk; nltk.download('punkt'); nltk.download('stopwords')"

# Copy your application code and models
COPY python-ml/ml_service.py .
COPY python-ml/vectorizer.pkl .
COPY python-ml/model.pkl .

# Expose the port used by uvicorn
EXPOSE 8000

# Run with uvicorn (no numpy conflicts, built for production)
CMD ["uvicorn", "ml_service:app", "--host", "0.0.0.0", "--port", "8000"]