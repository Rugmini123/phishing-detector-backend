from flask import Flask, request, jsonify
from flask_cors import CORS
import joblib
import pandas as pd
from feature_extractor import extract_features

app = Flask(__name__)
CORS(app)  # allows the frontend (different origin) to call this API

# Load model and feature order once, at startup
model = joblib.load("phishing_model.pkl")
feature_columns = joblib.load("feature_columns.pkl")


@app.route("/")
def home():
    return jsonify({"message": "Phishing Detection API is running."})


@app.route("/predict", methods=["POST"])
def predict():
    data = request.get_json()

    if not data or "url" not in data:
        return jsonify({"error": "Please provide a 'url' in the request body."}), 400

    url = data["url"].strip()

    if not url.startswith("http://") and not url.startswith("https://"):
        url = "http://" + url

    try:
        features_dict = extract_features(url)

        features_row = [features_dict[col] for col in feature_columns]
        features_df = pd.DataFrame([features_row], columns=feature_columns)

        prediction = model.predict(features_df)[0]
        probability = model.predict_proba(features_df)[0]

        result = "Legitimate" if prediction == 1 else "Phishing"
        confidence = round(max(probability) * 100, 2)

        return jsonify({
            "url": url,
            "prediction": result,
            "confidence": f"{confidence}%"
        })

    except Exception as e:
        return jsonify({"error": f"Could not analyze this URL. Details: {str(e)}"}), 500


if __name__ == "__main__":
    app.run(debug=True, port=5000)