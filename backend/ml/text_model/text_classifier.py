"""Trained scikit-learn TF-IDF + LogisticRegression classifier for suspicious text & social engineering."""

from __future__ import annotations

import re
import threading
import time
from typing import Any

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

from app.services.url_privacy import sanitize_url_for_analysis


# Curated balanced dataset: (text, label: 1=phishing/scam, 0=legitimate)
_TEXT_DATASET: list[tuple[str, int]] = [
    ("Urgent security alert: your bank account has been suspended due to unusual login activity. Verify your identity immediately.", 1),
    ("Dear customer, your SBI netbanking KYC has expired. Click here to update PAN and avoid account block within 24 hours.", 1),
    ("PayPal notice: unauthorized payment of $489.00 detected. Log in now to cancel transaction or confirm your password.", 1),
    ("HDFC Bank alert: your debit card is temporarily locked. Complete urgent KYC verification on our secure portal.", 1),
    ("Wells Fargo online banking: suspicious sign-in from unknown device. Confirm your credentials and SSN immediately.", 1),
    ("Chase fraud prevention: your checking account will be closed unless you verify your ATM PIN and passcode today.", 1),
    ("Microsoft 365 password expired today. Sign in immediately at the link below to keep your corporate mailbox active.", 1),
    ("Action required: confirm your Citibank credit card CVV and expiry date to prevent permanent suspension.", 1),
    ("ICICI Bank: update your mobile banking MPIN via this verification link immediately.", 1),
    ("Apple ID locked for security reasons. Verify billing details and password to restore access.", 1),
    ("Urgent tax refund pending: enter your bank routing number and online login to claim $1,240.", 1),
    ("Security warning: multiple failed logins detected. Reset your corporate SSO password now via external portal.", 1),
    ("Congratulations! You won Rs 4,999 cashback on Google Pay. Enter your UPI PIN to receive money into your account.", 1),
    ("Scan this QR code and approve the collect request of Rs 2,500 to receive your marketplace refund.", 1),
    ("Paytm KYC pending: your wallet will be deactivated tonight. Call support or tap link to verify.", 1),
    ("PhonePe reward claimed: approve payment request in your UPI app and enter MPIN to credit Rs 1,999.", 1),
    ("Your electricity bill is unpaid and power will be disconnected tonight. Pay immediately via this payment link.", 1),
    ("Share the 6-digit OTP sent to your mobile to cancel an unauthorized Rs 15,000 debit.", 1),
    ("FedEx package held at customs. Pay small clearance fee of $2.99 with your card details to release delivery.", 1),
    ("Bank executive calling: read back the verification code to reverse fraudulent IMPS transfer.", 1),
    ("Amazon Prime billing failed: update your credit card and password within 12 hours to avoid suspension.", 1),
    ("Netflix membership on hold: confirm payment details immediately at account-billing-verify.example.", 1),
    ("Your LinkedIn account has restricted access. Confirm your email password now to restore profile.", 1),
    ("Final warning: legal action will be initiated unless you settle pending dues via this link today.", 1),
    ("Your monthly e-statement for ending 4821 is now available inside your official mobile banking app.", 0),
    ("Reminder: never share your OTP, UPI PIN, CVV, or password with anyone. Our staff will never ask for them.", 0),
    ("Scheduled system maintenance will occur on Sunday from 02:00 to 04:00 UTC. No action is required.", 0),
    ("Your direct deposit of $2,450.00 from Acme Payroll has been credited to your checking account.", 0),
    ("Thank you for your payment of Rs 850.00 to Metro Utility Services. Receipt #MU-90821 is attached.", 0),
    ("Quarterly security awareness training is due next Friday. Access the course through the internal intranet.", 0),
    ("Your order #AMZ-77412 has shipped and is expected to arrive Thursday between 9am and 5pm.", 0),
    ("Meeting invitation: Q3 Risk & Compliance Review at 10:30 AM in Conference Room B.", 0),
    ("Two-factor authentication sign-in approved from your registered macOS workstation.", 0),
    ("Your credit card statement balance is $312.40 with minimum payment due on the 25th.", 0),
    ("GitHub pull request #412 approved and merged into main branch by engineering lead.", 0),
    ("Invoice #2026-091 for cloud hosting services is paid in full via autopay.", 0),
    ("Welcome to Spot the Fake security digest. Zero critical alerts were triggered in this morning check.", 0),
    ("UPI transaction successful: Rs 240.00 paid to FreshMart Groceries. Ref 4192837465.", 0),
    ("Your flight itinerary for Monday departure is confirmed. Check-in opens 24 hours prior.", 0),
    ("HR reminder: please review the updated employee benefits handbook when convenient.", 0),
    ("Monthly salary credit notification: your payroll transfer has been processed for this cycle.", 0),
    ("Your savings account interest credit of Rs 412.50 has been posted for Q3.", 0),
    ("Calendar invite: weekly engineering standup moved to 10:00 AM tomorrow.", 0),
    ("Your online purchase receipt from CloudBooks Store is archived in your order history.", 0),
    ("Project documentation has been updated in the shared repository with release notes.", 0),
    ("Your subscription renewal receipt for Developer Tools Pro has been issued.", 0),
    ("Library book return reminder: two borrowed titles are due next Wednesday.", 0),
    ("Conference registration confirmed for Annual Cybersecurity Symposium 2026.", 0),
]

_URL_RE = re.compile(r"https?://[^\s<>'\"()]+", re.IGNORECASE)
_SENSITIVE_LURE_RE = re.compile(
    r"\b(otp|cvv|cvc|pin|mpin|upi\s*pin|password|passcode|ssn|routing\s*number|seed\s*phrase)\b",
    re.IGNORECASE,
)
_URGENCY_RE = re.compile(
    r"\b(urgent|immediately|suspended|locked|within\s+\d+\s+hours|deactivated|final\s+warning|unauthorized)\b",
    re.IGNORECASE,
)


class SuspiciousTextClassifier:
    """TF-IDF + LogisticRegression classifier with explainable token contributions and offline eval."""

    def __init__(self):
        self._lock = threading.Lock()
        self._pipeline: Pipeline | None = None
        self._eval_metrics: dict[str, Any] | None = None

    def _ensure_trained(self) -> Pipeline:
        if self._pipeline is not None:
            return self._pipeline
        with self._lock:
            if self._pipeline is not None:
                return self._pipeline
            texts = [t for t, _ in _TEXT_DATASET]
            labels = [y for _, y in _TEXT_DATASET]
            pipeline = Pipeline([
                ("tfidf", TfidfVectorizer(ngram_range=(1, 2), lowercase=True, max_features=3000, sublinear_tf=True)),
                ("clf", LogisticRegression(C=3.0, max_iter=500, class_weight="balanced", random_state=42)),
            ])
            pipeline.fit(texts, labels)
            self._pipeline = pipeline
            return pipeline

    def evaluate_holdout(self) -> dict[str, Any]:
        """Measure actual holdout classification metrics on the curated text benchmark."""
        if self._eval_metrics is not None:
            return dict(self._eval_metrics)
        texts = [t for t, _ in _TEXT_DATASET]
        labels = np.asarray([y for _, y in _TEXT_DATASET], dtype=int)
        X_train, X_test, y_train, y_test = train_test_split(
            texts, labels, test_size=0.3, random_state=42, stratify=labels
        )
        pipe = Pipeline([
            ("tfidf", TfidfVectorizer(ngram_range=(1, 2), lowercase=True, max_features=3000, sublinear_tf=True)),
            ("clf", LogisticRegression(C=3.0, max_iter=500, class_weight="balanced", random_state=42)),
        ])
        pipe.fit(X_train, y_train)
        probs = pipe.predict_proba(X_test)[:, 1]
        preds = (probs >= 0.55).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_test, preds, labels=[0, 1]).ravel()
        fpr = float(fp / (fp + tn)) if (fp + tn) else 0.0
        self._eval_metrics = {
            "model_name": "Suspicious Text NLP (TF-IDF + Logistic Regression)",
            "dataset": "Curated Phishing & Social-Engineering Text Corpus (synthetic benchmark)",
            "samples_total": len(texts),
            "test_samples": int(len(y_test)),
            "accuracy": round(float(accuracy_score(y_test, preds)), 4),
            "precision": round(float(precision_score(y_test, preds, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, preds, zero_division=0)), 4),
            "f1": round(float(f1_score(y_test, preds, zero_division=0)), 4),
            "fpr": round(fpr, 4),
            "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
            "evaluation_date": "2026-12-13",
            "note": "Offline curated benchmark metrics; not live production accuracy.",
        }
        return dict(self._eval_metrics)

    def predict(self, text: str) -> dict[str, Any]:
        clean = (text or "").strip()
        if not clean:
            return {
                "phishing_probability": 0.0,
                "label": "benign",
                "attributions": [],
                "embedded_urls": [],
                "sensitive_credential_lure": False,
                "urgency_detected": False,
                "reasons": [],
            }

        start = time.perf_counter()
        pipeline = self._ensure_trained()
        phishing_prob = float(pipeline.predict_proba([clean])[0][1])

        vectorizer: TfidfVectorizer = pipeline.named_steps["tfidf"]
        clf: LogisticRegression = pipeline.named_steps["clf"]
        vec = vectorizer.transform([clean])
        names = vectorizer.get_feature_names_out()
        coefs = clf.coef_[0]
        contribs = []
        for idx in vec.nonzero()[1]:
            val = float(vec[0, idx] * coefs[idx])
            if abs(val) > 1e-4:
                contribs.append({
                    "feature": f"text_term:{names[idx]}",
                    "value": round(float(vec[0, idx]), 3),
                    "contribution": round(val, 4),
                    "direction": "increases_risk" if val > 0 else "reduces_risk",
                })
        contribs.sort(key=lambda item: abs(item["contribution"]), reverse=True)

        lure = bool(_SENSITIVE_LURE_RE.search(clean))
        urgency = bool(_URGENCY_RE.search(clean))
        embedded_urls = []
        for raw_u in list(dict.fromkeys(_URL_RE.findall(clean)))[:5]:
            safe_u = sanitize_url_for_analysis(raw_u)
            if safe_u:
                embedded_urls.append(safe_u)

        reasons = []
        if phishing_prob >= 0.60:
            reasons.append(f"NLP text classifier detected social-engineering phrasing (probability {phishing_prob:.0%}).")
        if lure:
            reasons.append("Text requests sensitive credentials or payment secrets (OTP, PIN, CVV, or password).")
        if urgency:
            reasons.append("Text uses high-pressure urgency or account-suspension language.")
        if embedded_urls:
            reasons.append(f"Text contains {len(embedded_urls)} embedded URL(s) extracted for cross-verification.")

        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        return {
            "phishing_probability": round(phishing_prob, 4),
            "label": "suspicious" if phishing_prob >= 0.55 else "benign",
            "attributions": contribs[:6],
            "embedded_urls": embedded_urls,
            "sensitive_credential_lure": lure,
            "urgency_detected": urgency,
            "reasons": reasons,
            "latency_ms": elapsed_ms,
        }


suspicious_text_classifier = SuspiciousTextClassifier()
