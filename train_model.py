"""
Train a Machine Learning model for Phishing Website Detection
Uses Random Forest classifier with synthetic + real-world inspired data
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (classification_report, confusion_matrix,
                              accuracy_score, roc_auc_score)
from sklearn.pipeline import Pipeline
import joblib
import os
from feature_extractor import extract_features_from_url, FEATURE_NAMES


def generate_training_data():
    """
    Generate a labeled dataset using real phishing and legitimate URL patterns.
    Returns features (X) and labels (y): 1 = phishing, 0 = legitimate
    """
    
    # --- Legitimate URLs ---
    legitimate_urls = [
        "https://www.google.com",
        "https://www.facebook.com",
        "https://www.amazon.com",
        "https://www.microsoft.com",
        "https://www.apple.com",
        "https://www.twitter.com",
        "https://www.linkedin.com",
        "https://www.wikipedia.org",
        "https://www.youtube.com",
        "https://www.netflix.com",
        "https://www.github.com",
        "https://www.stackoverflow.com",
        "https://www.reddit.com",
        "https://www.instagram.com",
        "https://www.dropbox.com",
        "https://www.paypal.com",
        "https://www.ebay.com",
        "https://www.walmart.com",
        "https://www.target.com",
        "https://www.bestbuy.com",
        "https://www.cnn.com",
        "https://www.bbc.com",
        "https://www.nytimes.com",
        "https://www.weather.com",
        "https://www.espn.com",
        "https://www.adobe.com",
        "https://www.oracle.com",
        "https://www.salesforce.com",
        "https://www.zoom.us",
        "https://www.slack.com",
        "https://www.spotify.com",
        "https://www.twitch.tv",
        "https://www.quora.com",
        "https://www.medium.com",
        "https://www.wordpress.com",
        "https://www.shopify.com",
        "https://www.stripe.com",
        "https://www.cloudflare.com",
        "https://www.digitalocean.com",
        "https://www.aws.amazon.com",
        "https://www.coursera.org",
        "https://www.udemy.com",
        "https://www.khanacademy.org",
        "https://www.edx.org",
        "https://www.duolingo.com",
        "https://www.canva.com",
        "https://www.figma.com",
        "https://www.notion.so",
        "https://www.trello.com",
        "https://www.atlassian.com",
        "https://www.mail.google.com",
        "https://www.drive.google.com",
        "https://www.docs.google.com",
        "https://www.calendar.google.com",
        "https://www.maps.google.com",
        "https://www.play.google.com",
        "https://www.store.apple.com",
        "https://www.support.microsoft.com",
        "https://www.help.amazon.com",
        "https://www.account.live.com",
        "https://www.login.microsoftonline.com",
        "https://www.portal.azure.com",
        "https://www.console.aws.amazon.com",
        "https://www.developer.apple.com",
        "https://www.developer.android.com",
        "https://www.docs.python.org",
        "https://www.pypi.org",
        "https://www.npmjs.com",
        "https://www.docker.com",
        "https://www.kubernetes.io",
        "https://www.mozilla.org",
        "https://www.firefox.com",
        "https://www.opera.com",
        "https://www.brave.com",
        "https://www.tor.project.org",
        "https://www.protonmail.com",
        "https://www.tutanota.com",
        "https://www.signal.org",
        "https://www.whatsapp.com",
        "https://www.telegram.org",
        "https://www.discord.com",
        "https://www.skype.com",
        "https://www.teams.microsoft.com",
        "https://www.webex.com",
        "https://www.gotomeeting.com",
        "https://www.cisco.com",
        "https://www.hp.com",
        "https://www.dell.com",
        "https://www.lenovo.com",
        "https://www.samsung.com",
        "https://www.lg.com",
        "https://www.sony.com",
        "https://www.panasonic.com",
        "https://www.asus.com",
        "https://www.acer.com",
        "https://www.intel.com",
        "https://www.amd.com",
        "https://www.nvidia.com",
        "https://www.qualcomm.com",
        "https://www.arm.com",
    ]

    # --- Phishing URLs ---
    phishing_urls = [
        "http://192.168.1.1/login",
        "http://paypal-secure-login.com/verify",
        "http://amazon-account-update.tk/login.php",
        "http://facebook-login-secure.com/account",
        "http://www.bankofamerica-secure.net/signin",
        "http://bit.ly/3xyz123",
        "http://login.microsoftonline-secure.com",
        "http://accounts.google.com-secure.tk",
        "http://www.apple-id-verify.com/signin",
        "http://ebay-account-suspended.com/reactivate",
        "http://10.0.0.1/admin/login",
        "http://paypal.com.verify-account.tk",
        "http://www.amazon.com-login.info/verify",
        "http://secure.facebook.com.phish.net/login",
        "http://netflix-payment-update.com/billing",
        "http://chase-bank-verify.net/confirm",
        "http://wellsfargo-secure-login.com",
        "http://citibank-account-locked.com/unlock",
        "http://irs-tax-refund.com/claim",
        "http://fedex-package-update.net/track",
        "http://dhl-shipment-notification.com/verify",
        "http://ups-delivery-confirm.net/track",
        "http://usps-package-verify.com/confirm",
        "http://linkedin-account-verify.net/signin",
        "http://instagram-login-secure.com/account",
        "http://twitter-verify-account.com/signin",
        "http://dropbox-secure-link.com/files",
        "http://steam-gift-card.tk/redeem",
        "http://apple-icloud-verify.com/signin",
        "http://microsoft-account-help.net/verify",
        "http://google-account-recovery.info/signin",
        "http://youtube-premium-offer.com/subscribe",
        "http://spotify-free-premium.tk/activate",
        "http://netflix-free-trial.net/activate",
        "http://amazon-prime-renewal.info/update",
        "http://www.paypal-login.support/verify",
        "http://secure-bank-login-verify.com",
        "http://account-verify-secure.net/login",
        "http://login-secure-update.info/confirm",
        "http://verify-account-now.com/login",
        "http://tinyurl.com/fake-login",
        "http://goo.gl/phishing",
        "http://ow.ly/scam123",
        "http://t.co/fake-bank",
        "http://172.16.254.1/login.html",
        "http://phishing-site.com/login?redirect=%2Faccount",
        "http://fake-login%20page.com/signin",
        "http://www.paypal-update.com/account/login?cmd=signin",
        "http://my-bank-secure-login.com:8080/verify",
        "http://login@fake-bank.com/dashboard",
        "http://amazon.com.login.verify.account.suspended-fake.tk",
        "http://paypal.secure.confirm.update-billing.info",
        "http://apple.com-verify.signin.account.recovery.tk",
        "http://microsoft.com.onlinebanking.secure.update.net",
        "http://www.secure-login-verify-account.com",
        "http://account-suspended-verify-now.net",
        "http://confirm-identity-secure.com/login",
        "http://verify-payment-method.net/update",
        "http://billing-update-required.com/account",
        "http://security-alert-signin.net/verify",
        "http://unusual-activity-detected.com/secure",
        "http://account-locked-verify.info/unlock",
        "http://password-reset-required.net/confirm",
        "http://login-attempt-blocked.com/verify",
        "http://suspicious-login-alert.net/secure",
        "http://credential-update-required.com",
        "http://phishing-attack-site.com/login",
        "http://fake-banking-site.net/signin",
        "http://fraudulent-login.info/account",
        "http://malicious-link.tk/redirect",
        "http://scam-website.com/free-money",
        "http://fake-prize-winner.net/claim",
        "http://lottery-winner-2024.com/collect",
        "http://bitcoin-investment-scam.net/profit",
        "http://get-rich-quick-scheme.info",
        "http://free-iphone-winner.tk/claim",
        "http://dating-scam-site.com/meet",
        "http://romance-fraud.net/connect",
        "http://job-offer-scam.info/apply",
        "http://work-from-home-scam.com/earn",
        "http://survey-scam-reward.net/complete",
        "http://fake-antivirus-alert.com/scan",
        "http://tech-support-scam.net/help",
        "http://computer-virus-detected.info/fix",
        "http://microsoft-support-scam.com/call",
        "http://apple-support-fraud.net/contact",
        "http://www.payp4l-secure.com/login",
        "http://www.g00gle-verify.com/signin",
        "http://www.amaz0n-secure.net/account",
        "http://www.faceb00k-login.com/verify",
        "http://www.app1e-id.com/signin",
        "http://www.microsoFt-update.com/security",
        "http://www.twitterr-verify.com/account",
        "http://www.linkedln-secure.com/signin",
        "http://paypal.com-accountupdate.info",
        "http://amazon.com-orderconfirm.net",
        "http://apple.com-idsupport.info",
        "http://google.com-securelogin.tk",
        "http://facebook.com-helpdesk.net",
        "http://login.verify.account.paypal.scam.com",
        "http://secure.account.update.amazon.phish.net",
    ]

    # Extract features
    print("Extracting features from URLs...")
    
    X, y = [], []
    
    for url in legitimate_urls:
        try:
            features = extract_features_from_url(url)
            X.append(features)
            y.append(0)  # 0 = legitimate
        except Exception as e:
            print(f"Error with {url}: {e}")
    
    for url in phishing_urls:
        try:
            features = extract_features_from_url(url)
            X.append(features)
            y.append(1)  # 1 = phishing
        except Exception as e:
            print(f"Error with {url}: {e}")
    
    # Add synthetic data to balance and augment the dataset
    X_synth, y_synth = generate_synthetic_data(5000)
    X.extend(X_synth)
    y.extend(y_synth)
    
    return np.array(X), np.array(y)


def generate_synthetic_data(n_samples=5000):
    """
    Generate synthetic training data based on known phishing characteristics.
    This simulates realistic URL feature distributions.
    """
    np.random.seed(42)
    n_each = n_samples // 2
    X, y = [], []
    
    # --- Legitimate URL feature patterns ---
    for _ in range(n_each):
        features = [
            np.random.randint(15, 60),       # url_length (shorter)
            1,                                # has_https (almost always)
            0,                                # has_ip_address (no)
            0,                                # has_at_symbol (no)
            0,                                # has_double_slash (no)
            np.random.choice([0, 1], p=[0.7, 0.3]),  # has_dash (sometimes)
            np.random.randint(0, 2),          # subdomain_count (0-1)
            np.random.randint(0, 3),          # url_depth (low)
            np.random.choice([0, 1], p=[0.8, 0.2]),  # has_suspicious_words
            np.random.randint(0, 5),          # digit_count (few)
            np.random.randint(10, 40),        # letter_count
            0,                                # shortening_service (no)
            np.random.choice([0, 1], p=[0.7, 0.3]),  # prefix_suffix
            np.random.randint(0, 10),         # query_length (short)
            np.random.randint(5, 25),         # domain_length (normal)
            np.random.randint(2, 5),          # dot_count
            np.random.randint(0, 3),          # special_char_count (few)
            0,                                # has_port (no)
            np.random.randint(2, 4),          # tld_length
            0,                                # has_encoded_chars (no)
        ]
        X.append(features)
        y.append(0)
    
    # --- Phishing URL feature patterns ---
    for _ in range(n_each):
        features = [
            np.random.randint(70, 200),       # url_length (much longer)
            np.random.choice([0, 1], p=[0.7, 0.3]),  # has_https (often no)
            np.random.choice([0, 1], p=[0.6, 0.4]),  # has_ip_address (sometimes)
            np.random.choice([0, 1], p=[0.5, 0.5]),  # has_at_symbol (often yes)
            np.random.choice([0, 1], p=[0.4, 0.6]),  # has_double_slash
            np.random.choice([0, 1], p=[0.3, 0.7]),  # has_dash (frequent)
            np.random.randint(2, 6),          # subdomain_count (many)
            np.random.randint(3, 8),          # url_depth (deeper)
            np.random.choice([0, 1], p=[0.3, 0.7]),  # has_suspicious_words
            np.random.randint(5, 20),         # digit_count (more digits)
            np.random.randint(5, 30),         # letter_count
            np.random.choice([0, 1], p=[0.7, 0.3]),  # shortening_service
            np.random.choice([0, 1], p=[0.3, 0.7]),  # prefix_suffix
            np.random.randint(10, 80),        # query_length (long)
            np.random.randint(15, 60),        # domain_length (long)
            np.random.randint(4, 12),         # dot_count (many)
            np.random.randint(3, 15),         # special_char_count (many)
            np.random.choice([0, 1], p=[0.6, 0.4]),  # has_port (sometimes)
            np.random.randint(1, 3),          # tld_length
            np.random.choice([0, 1], p=[0.5, 0.5]),  # has_encoded_chars
        ]
        X.append(features)
        y.append(1)
    
    return X, y


def train_model():
    """Train and save the phishing detection model"""
    print("=" * 60)
    print("   Phishing Website Detection - Model Training")
    print("=" * 60)
    
    # Generate training data
    X, y = generate_training_data()
    print(f"\nDataset: {len(X)} samples ({sum(y==0)} legitimate, {sum(y==1)} phishing)")
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    print(f"Training: {len(X_train)} | Test: {len(X_test)}")
    
    # Build pipeline with Random Forest
    print("\nTraining Random Forest model...")
    pipeline = Pipeline([
        ('scaler', StandardScaler()),
        ('classifier', RandomForestClassifier(
            n_estimators=200,
            max_depth=20,
            min_samples_split=5,
            min_samples_leaf=2,
            random_state=42,
            n_jobs=-1
        ))
    ])
    
    pipeline.fit(X_train, y_train)
    
    # Evaluate
    y_pred = pipeline.predict(X_test)
    y_prob = pipeline.predict_proba(X_test)[:, 1]
    
    acc = accuracy_score(y_test, y_pred)
    auc = roc_auc_score(y_test, y_prob)
    
    print(f"\nModel Performance:")
    print(f"  Accuracy : {acc * 100:.2f}%")
    print(f"  AUC-ROC  : {auc:.4f}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred,
                                target_names=['Legitimate', 'Phishing']))
    
    print("Confusion Matrix:")
    cm = confusion_matrix(y_test, y_pred)
    print(f"  True Negative  (Legit correct)    : {cm[0][0]}")
    print(f"  False Positive (Legit as Phishing) : {cm[0][1]}")
    print(f"  False Negative (Phishing as Legit) : {cm[1][0]}")
    print(f"  True Positive  (Phishing correct)  : {cm[1][1]}")
    
    # Cross-validation
    cv_scores = cross_val_score(pipeline, X, y, cv=5, scoring='accuracy')
    print(f"\nCross-Validation (5-fold): {cv_scores.mean()*100:.2f}% ± {cv_scores.std()*100:.2f}%")
    
    # Save model
    os.makedirs('models', exist_ok=True)
    model_path = 'models/phishing_model.pkl'
    joblib.dump(pipeline, model_path)
    print(f"\nModel saved to: {model_path}")
    
    # Save feature names for reference
    import json
    from feature_extractor import FEATURE_NAMES
    with open('models/feature_names.json', 'w') as f:
        json.dump(FEATURE_NAMES, f, indent=2)
    
    print("Feature names saved to: models/feature_names.json")
    print("\nTraining complete!")
    
    return pipeline


if __name__ == "__main__":
    train_model()
