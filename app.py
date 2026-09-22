from flask import Flask, render_template, request
import pandas as pd
import pickle
import os
import smtplib

from email.message import EmailMessage
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.model_selection import train_test_split

from feature import FeatureExtraction


app = Flask(__name__)

# =========================================================
# CONFIGURATION
# =========================================================

DATASET = "phishing.csv"
MODEL_PATH = "pickle/model.pkl"

SENDER_EMAIL = "sample@gmail.com"
RECEIVER_EMAIL = "sample@gmail.com"

# Set this in Windows before running:
# set GMAIL_APP_PASSWORD=your_app_password
GMAIL_APP_PASSWORD = os.getenv("GMAIL_APP_PASSWORD")


# =========================================================
# TRAIN MODEL
# =========================================================

def train_model():

    print("\n========================================")
    print("TRAINING MODEL")
    print("========================================")

    if not os.path.exists(DATASET):
        raise FileNotFoundError(
            f"Dataset not found: {DATASET}"
        )

    df = pd.read_csv(DATASET)

    print("Dataset shape:", df.shape)
    print("Dataset columns:", len(df.columns))

    # -----------------------------------------------------
    # Dataset structure:
    #
    # Column 0      = index
    # Columns 1:-1  = 30 URL features
    # Last column    = class
    # -----------------------------------------------------

    X = df.iloc[:, 1:-1].values
    y = df.iloc[:, -1].values

    print("Feature count:", X.shape[1])
    print("Class labels:", sorted(pd.Series(y).unique()))

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y
    )

    model = GradientBoostingClassifier(
        n_estimators=100,
        learning_rate=0.1,
        max_depth=3,
        random_state=42
    )

    model.fit(X_train, y_train)

    os.makedirs("pickle", exist_ok=True)

    with open(MODEL_PATH, "wb") as f:
        pickle.dump(model, f)

    print("Model trained successfully.")
    print("Model classes:", model.classes_)
    print("Model features:", model.n_features_in_)

    return model


# =========================================================
# LOAD MODEL
# =========================================================

def load_model():

    if not os.path.exists(MODEL_PATH):

        print("No model found. Training new model...")
        return train_model()

    try:

        with open(MODEL_PATH, "rb") as f:
            loaded_model = pickle.load(f)

        print("\n========================================")
        print("MODEL LOADED")
        print("========================================")

        print("Model classes:", loaded_model.classes_)
        print("Number of features:", loaded_model.n_features_in_)

        # Make sure the model expects 30 features.
        if loaded_model.n_features_in_ != 30:

            print(
                "Old model detected. "
                "Retraining with 30 features..."
            )

            return train_model()

        return loaded_model

    except Exception as e:

        print("Could not load model:", e)
        print("Training a new model...")

        return train_model()


model = load_model()


# =========================================================
# SHOW MODEL INFORMATION
# =========================================================

print("\n========================================")
print("FINAL MODEL INFORMATION")
print("========================================")
print("Classes:", model.classes_)
print("Number of features:", model.n_features_in_)
print("========================================\n")


# =========================================================
# SEND EMAIL
# =========================================================

def send_email(url, confidence):

    if not GMAIL_APP_PASSWORD:

        print(
            "\nGmail App Password is not configured."
        )

        return

    msg = EmailMessage()

    msg["Subject"] = "Phishing URL Detected"
    msg["From"] = SENDER_EMAIL
    msg["To"] = RECEIVER_EMAIL

    msg.set_content(
        f"""
Phishing URL Detected!

URL:
{url}

Detection Confidence:
{confidence:.2f}%

This email was automatically generated
by the Phishing URL Detection System.
"""
    )

    try:

        with smtplib.SMTP(
            "smtp.gmail.com",
            587
        ) as server:

            server.starttls()

            server.login(
                SENDER_EMAIL,
                GMAIL_APP_PASSWORD
            )

            server.send_message(msg)

        print("Phishing notification email sent successfully.")

    except Exception as e:

        print("Email error:", e)


# =========================================================
# PREDICT URL
# =========================================================

def predict_url(url):

    print("\n========================================")
    print("NEW URL CHECK")
    print("========================================")

    print("URL:", url)

    # -----------------------------------------------------
    # FEATURE EXTRACTION
    # -----------------------------------------------------

    feature_extractor = FeatureExtraction(url)

    features = feature_extractor.getFeaturesList()

    print("Number of extracted features:", len(features))
    print("Extracted features:", features)

    if len(features) != 30:

        raise ValueError(
            f"Expected 30 features, "
            f"but got {len(features)}"
        )

    # -----------------------------------------------------
    # CREATE DATAFRAME
    # -----------------------------------------------------

    features_df = pd.DataFrame(
        [features]
    )

    # -----------------------------------------------------
    # PREDICTION
    # -----------------------------------------------------

    prediction = model.predict(
        features_df
    )[0]

    probabilities = model.predict_proba(
        features_df
    )[0]

    probability_map = dict(
        zip(
            model.classes_,
            probabilities
        )
    )

    print("Model classes:", model.classes_)
    print("Raw prediction:", prediction)
    print("Probability map:", probability_map)

    # -----------------------------------------------------
    # IMPORTANT:
    #
    # This project uses:
    #
    # -1 = phishing
    #  1 = legitimate
    #
    # If your phishing.csv uses the opposite labels,
    # change PHISHING_LABEL below.
    # -----------------------------------------------------

    PHISHING_LABEL = -1
    LEGITIMATE_LABEL = 1

    # -----------------------------------------------------
    # CHECK THAT EXPECTED LABELS EXIST
    # -----------------------------------------------------

    available_classes = list(model.classes_)

    if PHISHING_LABEL not in available_classes:

        raise ValueError(
            f"Phishing label {PHISHING_LABEL} "
            f"does not exist in model classes: "
            f"{available_classes}"
        )

    if LEGITIMATE_LABEL not in available_classes:

        raise ValueError(
            f"Legitimate label {LEGITIMATE_LABEL} "
            f"does not exist in model classes: "
            f"{available_classes}"
        )

    # -----------------------------------------------------
    # GET CONFIDENCE
    # -----------------------------------------------------

    phishing_probability = (
        probability_map[PHISHING_LABEL] * 100
    )

    legitimate_probability = (
        probability_map[LEGITIMATE_LABEL] * 100
    )

    print(
        f"Phishing probability: "
        f"{phishing_probability:.2f}%"
    )

    print(
        f"Legitimate probability: "
        f"{legitimate_probability:.2f}%"
    )

    # -----------------------------------------------------
    # RESULT
    # -----------------------------------------------------

    if prediction == PHISHING_LABEL:

        result = {
            "type": "phishing",
            "result": "PHISHING",
            "confidence": phishing_probability,
            "phishing_probability": phishing_probability,
            "legitimate_probability": legitimate_probability
        }

    else:

        result = {
            "type": "legitimate",
            "result": "LEGITIMATE",
            "confidence": legitimate_probability,
            "phishing_probability": phishing_probability,
            "legitimate_probability": legitimate_probability
        }

    print("FINAL RESULT:", result)

    return result


# =========================================================
# HOME PAGE
# =========================================================

@app.route("/", methods=["GET", "POST"])
def home():

    result = None
    url = ""
    error = None

    if request.method == "POST":

        url = request.form.get(
            "url",
            ""
        ).strip()

        print("\nReceived URL:", url)

        if not url:

            error = "Please enter a URL."

        else:

            # Add HTTPS if user didn't provide a scheme.
            if not url.startswith(
                ("http://", "https://")
            ):

                url = "https://" + url

            try:

                result = predict_url(url)

                # -------------------------------------------------
                # AUTOMATIC EMAIL ONLY FOR PHISHING
                # -------------------------------------------------

                if result["type"] == "phishing":

                    send_email(
                        url,
                        result["confidence"]
                    )

            except Exception as e:

                error = str(e)

                print(
                    "\nPrediction error:",
                    e
                )

    return render_template(
        "index.html",
        result=result,
        url=url,
        error=error
    )


# =========================================================
# RUN APPLICATION
# =========================================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
