"""
Regenerate vectorizer.pkl and model.pkl using YOUR exact training code
This matches your Jupyter notebook perfectly with scikit-learn 1.3.2
"""

import numpy as np
import pandas as pd
import nltk
from nltk.corpus import stopwords
from nltk.stem.porter import PorterStemmer
import string
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, confusion_matrix
from sklearn.preprocessing import LabelEncoder

# Download NLTK data
nltk.download('punkt', quiet=True)
nltk.download('stopwords', quiet=True)

ps = PorterStemmer()

def TransformText(text):
    text = text.lower()
    text = nltk.word_tokenize(text)

    removed_special = []
    for i in text:
        if i.isalnum():
            removed_special.append(i)

    filtered_words = []
    for i in removed_special:
        if i not in stopwords.words("english") and i not in string.punctuation:
            filtered_words.append(i)

    stemmed_words = []
    for i in filtered_words:
        stemmed_words.append(ps.stem(i))
        
    return ' '.join(stemmed_words)

# STEP 1: Load and clean data
print("=" * 50)
print("LOADING AND CLEANING DATA")
print("=" * 50)

df = pd.read_csv('spam.csv', encoding='latin-1')
print(f"Original shape: {df.shape}")

# Drop unnecessary columns
df.drop(columns=['Unnamed: 2', 'Unnamed: 3', 'Unnamed: 4'], inplace=True)

# Rename columns
df.columns = ['classification', 'text_message']

# Encode labels
encoder = LabelEncoder()
df['classification'] = encoder.fit_transform(df['classification'])

# Remove duplicates
df = df.drop_duplicates(keep='first')
print(f"After cleaning: {df.shape}")
print(f"Ham: {(df['classification']==0).sum()}, Spam: {(df['classification']==1).sum()}")

# STEP 2: Preprocess text
print("\n" + "=" * 50)
print("PREPROCESSING TEXT")
print("=" * 50)

df['transformed_text'] = df['text_message'].apply(TransformText)
print("✅ Text preprocessing complete")

# STEP 3: Vectorize using TfidfVectorizer (YOUR METHOD - max_features=3000)
print("\n" + "=" * 50)
print("VECTORIZING TEXT WITH TF-IDF")
print("=" * 50)

tfid = TfidfVectorizer(max_features=3000)
X = tfid.fit_transform(df['transformed_text'])
y = df['classification'].values

print(f"Vectorized shape: {X.shape}")
print(f"Number of features: {X.shape[1]}")

# STEP 4: Split data
print("\n" + "=" * 50)
print("SPLITTING DATA")
print("=" * 50)

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)
print(f"Train size: {X_train.shape}")
print(f"Test size: {X_test.shape}")

# STEP 5: Train MultinomialNB (YOUR MODEL)
print("\n" + "=" * 50)
print("TRAINING MULTINOMIAL NAIVE BAYES")
print("=" * 50)

mnb = MultinomialNB()
mnb.fit(X_train, y_train)

# STEP 6: Evaluate
y_predict = mnb.predict(X_test)
accuracy = accuracy_score(y_test, y_predict)
precision = precision_score(y_test, y_predict)

print(f"Accuracy: {accuracy:.4f}")
print(f"Precision: {precision:.4f}")
print(f"Confusion Matrix:\n{confusion_matrix(y_test, y_predict)}")

# STEP 7: Save models
print("\n" + "=" * 50)
print("SAVING MODELS")
print("=" * 50)

joblib.dump(tfid, 'vectorizer.pkl')
joblib.dump(mnb, 'model.pkl')

print("✅ vectorizer.pkl saved")
print("✅ model.pkl saved")

# STEP 8: Verify models can be loaded
print("\n" + "=" * 50)
print("VERIFYING MODELS")
print("=" * 50)

test_vectorizer = joblib.load('vectorizer.pkl')
test_model = joblib.load('model.pkl')
print("✅ Models loaded successfully!")

# Test with sample
sample_msg = "Free entry in 2 a wkly comp to win FA Cup final tkts 21st May 2005"
sample_transformed = TransformText(sample_msg)
sample_vec = test_vectorizer.transform([sample_transformed])
sample_pred = test_model.predict(sample_vec)
sample_prob = test_model.predict_proba(sample_vec)

print(f"\nTest message: '{sample_msg}'")
print(f"Prediction: {'SPAM' if sample_pred[0] == 1 else 'HAM'}")
print(f"Confidence: {max(sample_prob[0]):.4f}")

print("\n" + "=" * 50)
print("✅ ALL DONE! Your models are ready for Render!")
print("=" * 50)