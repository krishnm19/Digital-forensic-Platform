import pickle
import os
from url_features import extract_url_features
from sklearn.ensemble import RandomForestClassifier

# Map classifications:
# 0 -> Safe
# 1 -> Suspicious
# 2 -> Phishing

training_data = [
    # --- SAFE URLs (0) ---
    ("https://www.google.com", 0, 7300),
    ("https://google.com", 0, 7300),
    ("https://www.wikipedia.org", 0, 8000),
    ("https://wikipedia.org", 0, 8000),
    ("https://github.com", 0, 5800),
    ("https://www.microsoft.com", 0, 10000),
    ("https://microsoft.com", 0, 10000),
    ("https://www.apple.com", 0, 10000),
    ("https://apple.com", 0, 10000),
    ("https://www.amazon.com", 0, 9500),
    ("https://amazon.com", 0, 9500),
    ("https://www.youtube.com", 0, 7000),
    ("https://youtube.com", 0, 7000),
    ("https://www.facebook.com", 0, 7500),
    ("https://facebook.com", 0, 7500),
    ("https://www.twitter.com", 0, 7000),
    ("https://twitter.com", 0, 7000),
    ("https://www.linkedin.com", 0, 8000),
    ("https://linkedin.com", 0, 8000),
    ("https://www.netflix.com", 0, 8500),
    ("https://netflix.com", 0, 8500),
    ("https://www.nytimes.com", 0, 9500),
    ("https://nytimes.com", 0, 9500),
    ("https://www.bbc.com", 0, 9000),
    ("https://bbc.com", 0, 9000),
    ("https://www.reddit.com", 0, 7200),
    ("https://reddit.com", 0, 7200),
    ("https://www.stackoverflow.com", 0, 6000),
    ("https://stackoverflow.com", 0, 6000),
    ("https://www.medium.com", 0, 4500),
    ("https://medium.com", 0, 4500),
    ("https://www.dropbox.com", 0, 6200),
    ("https://dropbox.com", 0, 6200),
    ("https://www.zoom.us", 0, 4000),
    ("https://zoom.us", 0, 4000),
    ("https://www.slack.com", 0, 5000),
    ("https://slack.com", 0, 5000),
    ("https://www.spotify.com", 0, 6500),
    ("https://spotify.com", 0, 6500),
    ("https://some-good-domain.org", 0, 3650),
    ("https://my-personal-blog.net", 0, 3650),
    ("https://internal-wiki.local", 0, 3650),


    # --- SUSPICIOUS URLs (1) ---
    ("http://verify-login-account-update.xyz", 1, 15),
    ("https://secure-login-portal-redirect.net/update", 1, 45),
    ("http://free-prize-winner-claim.info", 1, 10),
    ("http://login-confirm-wallet-validate.online", 1, 5),
    ("https://update-billing-refund-suspended.site", 1, 20),
    ("http://192.168.1.105/login.html", 1, 365),
    ("https://bit.ly/3k9a7B", 1, 4500),
    ("https://tinyurl.com/y7x8a9", 1, 5000),
    ("http://my-account-secure-signin.club", 1, 30),
    ("https://unusual-domain-name.biz/verify", 1, 60),
    ("http://paypal-billing-issue.cc", 1, 12),
    ("http://banking-credential-update.live", 1, 8),
    ("https://urgent-action-required-now.work", 1, 14),
    ("http://free-giftcard-claims.xyz", 1, 25),
    ("https://t.co/xyz123abc", 1, 6000),

    # --- PHISHING URLs (2) ---
    ("http://signin.paypal.com.verify-billing-update-details.xyz/login", 2, 2),
    ("http://secure-login.amazon.com.claim-prize-details.info/index.php", 2, 5),
    ("http://microsoft-verification-service-auth.com.security-alert-update.net/login", 2, 1),
    ("http://verify-bankofamerica.com.account-frozen.site/billing_verification", 2, 3),
    ("http://appleid.support-verification.com.credential-validate.online/confirm", 2, 4),
    ("http://chasebank.login-secure-portal.com.suspended-reactivation.xyz/chase", 2, 2),
    ("http://netflix-billing-update.com.refund-validate.site/login", 2, 6),
    ("http://google-drive-shared-file.com.unauthorized-access.xyz/view", 2, 3),
    ("http://wellsfargo-security-alert.com.confirm-identity.info/signin", 2, 1),
    ("http://facebook-login-helpcenter.com.account-recovery.xyz/login", 2, 4),
    ("http://blockchain-wallet-backup.com.recover-passphrase.site/wallet", 2, 2),
    ("http://metamask-security-update.com.restore-secret-phrase.xyz/auth", 2, 5),
    ("http://steam-community-giftcard.com.free-promo-codes.online/claim", 2, 3),
    ("http://binance-login-verification.com.security-confirm.info/login", 2, 2),
    ("http://dhl-package-delivery-tracking.com.update-address-billing.site/dhl", 2, 4)
]

def train_model():
    X = []
    y = []

    for url, label, age in training_data:
        features = extract_url_features(url, fetch_whois=False, domain_age_override=age)
        X.append(features)
        y.append(label)

    print(f"Training Random Forest Classifier on {len(X)} sample URLs...")
    clf = RandomForestClassifier(n_estimators=100, random_state=42)
    clf.fit(X, y)

    # Save model
    os.makedirs("models", exist_ok=True)
    model_path = "models/url_phishing_model.pkl"
    with open(model_path, "wb") as f:
        pickle.dump(clf, f)

    print(f"Model saved successfully to {model_path}!")

if __name__ == "__main__":
    train_model()
