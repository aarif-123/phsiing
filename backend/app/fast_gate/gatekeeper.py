
"""
Layer 2 Fast-Gate Gatekeeper: LightGBM URL Scorer + DistilBERT Text Scorer.
Supports URL-only, email-only, and combined email analysis.

Designed for IEEE SRS & SIH25159 latency requirements (<50ms target).
"""

from __future__ import annotations

import logging
import math
import os
import re
import time
import ipaddress
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import lightgbm as lgb
import numpy as np

from backend.app.cache.sqlite_store import SQLiteStore
from backend.app.fast_gate.url_features import (
    FEATURE_NAMES,
    extract_url_features,
)
from backend.app.schemas import (
    VerdictType,
)

logger = logging.getLogger(__name__)

LGBM_FEATURE_NAMES = [
    "URLLength",
    "DomainLength",
    "IsDomainIP",
    "TLDLength",
    "NoOfSubDomain",
    "HasObfuscation",
    "NoOfObfuscatedChar",
    "ObfuscationRatio",
    "NoOfLettersInURL",
    "LetterRatioInURL",
    "NoOfDegitsInURL",
    "DegitRatioInURL",
    "NoOfEqualsInURL",
    "NoOfQMarkInURL",
    "NoOfAmpersandInURL",
    "NoOfOtherSpecialCharsInURL",
    "SpacialCharRatioInURL",
    "IsHTTPS",
]

URGENCY_LEXICON = {
    "urgent": 2.5,
    "immediately": 2.2,
    "suspended": 3.0,
    "suspension": 3.0,
    "terminate": 2.8,
    "termination": 2.8,
    "action required": 2.6,
    "verify your identity": 3.2,
    "kyc verification": 3.5,
    "kyc expired": 3.6,
    "aadhaar": 2.0,
    "pan card": 2.0,
    "otp": 2.8,
    "password expired": 3.0,
    "scholarship approved": 2.4,
    "disbursement pending": 2.8,
    "claim now": 2.5,
    "within 24 hours": 2.7,
    "unauthorized access": 2.8,
    "security alert": 2.2,
    "bank account blocked": 3.5,
    "click here": 1.8,
}

def extract_lgbm_features(url: str) -> np.ndarray:
    """Extract the 18 features expected by the LightGBM model."""

    url_clean = url.strip()
    parsed = urlparse(url_clean)

    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()

    # Extract hostname safely, including IPv6 addresses.
    try:
        host = parsed.hostname or ""
    except ValueError:
        host = ""

    url_length = len(url_clean)
    domain_length = len(host)

    def is_ip_host(value: str) -> bool:
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False

    is_domain_ip = float(is_ip_host(host))

    host_parts = host.split(".")
    tld = host_parts[-1] if host_parts else ""
    tld_length = len(tld)

    is_two_part_tld = (
        len(host_parts) >= 3
        and host_parts[-2] in [
            "gov", "nic", "ac", "edu", "co", "org", "net"
        ]
        and len(host_parts[-1]) == 2
    )

    if is_two_part_tld:
        subdomain_parts = host_parts[:-3] if len(host_parts) > 3 else []
    else:
        subdomain_parts = host_parts[:-2] if len(host_parts) > 2 else []

    no_of_subdomain = float(len(subdomain_parts))

    hex_pattern = re.compile(r"%[0-9a-fA-F]{2}")
    obfuscated_count = len(hex_pattern.findall(url_clean))

    has_obfuscation = float(obfuscated_count > 0)
    no_of_obfuscated_char = float(obfuscated_count * 3)

    obfuscation_ratio = no_of_obfuscated_char / max(url_length, 1)

    no_of_letters = sum(c.isalpha() for c in url_clean)
    letter_ratio = no_of_letters / max(url_length, 1)

    no_of_digits = sum(c.isdigit() for c in url_clean)
    digit_ratio = no_of_digits / max(url_length, 1)

    no_of_equals = float(url_clean.count("="))
    no_of_qmark = float(url_clean.count("?"))
    no_of_ampersand = float(url_clean.count("&"))

    allowed_special = set(".:/-_~?=&%@")

    no_of_other_special = sum(
        1 for c in url_clean
        if not c.isalnum() and c not in allowed_special
    )

    total_special = sum(
        1 for c in url_clean if not c.isalnum()
    )

    special_char_ratio = total_special / max(url_length, 1)

    is_https = float(scheme == "https")

    features = np.array([
        url_length,
        domain_length,
        is_domain_ip,
        tld_length,
        no_of_subdomain,
        has_obfuscation,
        no_of_obfuscated_char,
        obfuscation_ratio,
        no_of_letters,
        letter_ratio,
        no_of_digits,
        digit_ratio,
        no_of_equals,
        no_of_qmark,
        no_of_ampersand,
        no_of_other_special,
        special_char_ratio,
        is_https,
    ], dtype=np.float32).reshape(1, -1)

    return features

class FastGatekeeper:
    """
    Layer 2 fast-gate classification.

    Supports:
        1. URL-only analysis.
        2. Email-only analysis.
        3. Combined URL and email analysis.

    URL classification: LightGBM.
    Text classification: DistilBERT ONNX / PyTorch / lexicon fallback.
    """

    def __init__(
        self,
        model_dir: Optional[str] = None,
        sqlite_store: Optional[SQLiteStore] = None,
    ):
        if model_dir is None:
            # gatekeeper.py is at backend/app/fast_gate/ → two parents up = backend/app/
            # Models live in backend/app/models/ (copied by Dockerfile, or downloaded from HF Hub)
            base_dir = (
                Path(__file__).resolve().parent.parent / "models"
            )
            base_dir.mkdir(parents=True, exist_ok=True)
            model_dir = str(base_dir)

        self.model_dir = Path(model_dir)
        self.sqlite_store = sqlite_store

        self.lgbm_model: Optional[lgb.Booster] = None
        self.onnx_session: Any = None
        self.onnx_tokenizer: Any = None
        self.torch_model: Any = None
        self.torch_device: Any = None

        self._init_lgbm_model()
        self._init_nlp_model()

    # ---------------------------------------------------------
    # MODEL INITIALIZATION
    # ---------------------------------------------------------

    def _init_lgbm_model(self) -> None:
        """Load the trained LightGBM model."""

        model_path = self.model_dir / "lgbm_fastgate.txt"

        if model_path.exists():
            try:
                self.lgbm_model = lgb.Booster(
                    model_file=str(model_path)
                )
                logger.info(
                    "Loaded LightGBM model from %s", model_path
                )
                return
            except Exception:
                logger.exception(
                    "Failed to load LightGBM model."
                )

        logger.info(
            "Generating deterministic bootstrap LightGBM model."
        )

        self.lgbm_model = self._train_bootstrap_model()
        self.lgbm_model.save_model(str(model_path))

    def _train_bootstrap_model(self) -> lgb.Booster:
        """
        Bootstrap model retained from the original implementation.

        IMPORTANT:
        Its training feature schema must match the inference schema.
        """

        np.random.seed(42)

        n_samples = 4000
        n_features = len(FEATURE_NAMES)

        x_benign = np.zeros(
            (n_samples // 2, n_features),
            dtype=np.float32,
        )

        x_benign[:, 0] = np.random.normal(
            35, 12, n_samples // 2
        ).clip(15, 80)

        x_benign[:, 1] = np.random.normal(
            14, 4, n_samples // 2
        ).clip(6, 25)

        x_benign[:, 4] = np.random.poisson(
            1.5, n_samples // 2
        ).clip(1, 3)

        x_benign[:, 5] = np.random.poisson(
            0.3, n_samples // 2
        ).clip(0, 1)

        x_benign[:, 7] = np.random.uniform(
            0.0, 0.05, n_samples // 2
        )

        x_benign[:, 8] = np.random.normal(
            2.8, 0.3, n_samples // 2
        )

        x_benign[:, 15] = 1.0

        x_phish = np.zeros(
            (n_samples // 2, n_features),
            dtype=np.float32,
        )

        x_phish[:, 0] = np.random.normal(
            85, 30, n_samples // 2
        ).clip(40, 250)

        x_phish[:, 1] = np.random.normal(
            28, 8, n_samples // 2
        ).clip(18, 60)

        x_phish[:, 4] = np.random.poisson(
            3.8, n_samples // 2
        ).clip(2, 8)

        x_phish[:, 5] = np.random.poisson(
            2.5, n_samples // 2
        ).clip(1, 6)

        x_phish[:, 6] = np.random.binomial(
            1, 0.15, n_samples // 2
        )

        x_phish[:, 7] = np.random.uniform(
            0.15, 0.5, n_samples // 2
        )

        x_phish[:, 8] = np.random.normal(
            4.3, 0.4, n_samples // 2
        )

        x_phish[:, 10] = np.random.binomial(
            1, 0.2, n_samples // 2
        )

        x_phish[:, 11] = np.random.binomial(
            1, 0.25, n_samples // 2
        )

        x_phish[:, 13] = np.random.binomial(
            1, 0.4, n_samples // 2
        )

        x_phish[:, 14] = np.random.binomial(
            1, 0.45, n_samples // 2
        )

        x_phish[:, 16] = np.random.poisson(
            2.2, n_samples // 2
        ).clip(1, 6)

        x_phish[:, 25] = np.random.binomial(
            1, 0.35, n_samples // 2
        )

        x_train = np.vstack([x_benign, x_phish])

        y_train = np.array(
            [0] * (n_samples // 2)
            + [1] * (n_samples // 2),
            dtype=np.int32,
        )

        train_data = lgb.Dataset(
            x_train,
            label=y_train,
            feature_name=FEATURE_NAMES,
        )

        params = {
            "objective": "binary",
            "metric": "binary_logloss",
            "boosting_type": "gbdt",
            "learning_rate": 0.08,
            "num_leaves": 31,
            "verbose": -1,
            "seed": 42,
        }

        return lgb.train(
            params,
            train_data,
            num_boost_round=120,
        )

    def _init_nlp_model(self) -> None:
        """Initialize DistilBERT using ONNX first, then PyTorch, then lexicon.

        ONNX is preferred for memory-constrained deployments such as Render's
        free tier. PyTorch is loaded only when ONNX cannot be initialized
        completely (including its tokenizer).
        """
        hf_repo = "tonjar01/phishing-distilbert-onnx"
        hf_token = os.environ.get("HF_TOKEN")

        self.onnx_session = None
        self.onnx_tokenizer = None
        self.torch_model = None
        self.torch_device = None

        # 1. Prefer a model already present in the container.
        onnx_path: Optional[Path] = (
            self.model_dir / "distilbert_urgency_int8.onnx"
        )

        # Git LFS pointer files are small text files, not usable ONNX models.
        if onnx_path.is_file():
            try:
                with onnx_path.open("rb") as model_file:
                    header = model_file.read(128)

                if header.startswith(b"version https://git-lfs"):
                    logger.warning(
                        "ONNX path %s contains a Git LFS pointer; "
                        "it will be downloaded from Hugging Face.",
                        onnx_path,
                    )
                    onnx_path = None
            except OSError:
                logger.exception(
                    "Could not inspect local ONNX file: %s",
                    onnx_path,
                )
                onnx_path = None

        # 2. Download ONNX only when a valid local file is unavailable.
        if onnx_path is None or not onnx_path.is_file():
            try:
                from huggingface_hub import hf_hub_download

                logger.info(
                    "Downloading ONNX model from Hugging Face: %s",
                    hf_repo,
                )
                downloaded_path = hf_hub_download(
                    repo_id=hf_repo,
                    filename="distilbert_urgency_int8.onnx",
                    token=hf_token,
                    local_dir=str(self.model_dir),
                )
                onnx_path = Path(downloaded_path)
                logger.info("ONNX model downloaded to %s", onnx_path)
            except Exception:
                logger.exception(
                    "Could not download ONNX model from Hugging Face."
                )
                onnx_path = None

        # 3. Initialize ONNX and its matching tokenizer as one unit.
        if onnx_path is not None and onnx_path.is_file():
            try:
                import onnxruntime as ort

                tokenizer = self._load_tokenizer()

                if tokenizer is None:
                    raise RuntimeError(
                        "ONNX tokenizer could not be loaded."
                    )

                session = ort.InferenceSession(
                    str(onnx_path),
                    providers=["CPUExecutionProvider"],
                )

                self.onnx_session = session
                self.onnx_tokenizer = tokenizer
                self.torch_model = None
                self.torch_device = None

                logger.info(
                    "Loaded DistilBERT ONNX model with tokenizer from %s.",
                    onnx_path,
                )
                return

            except Exception:
                # Do not leave a partially initialized ONNX backend active.
                self.onnx_session = None
                self.onnx_tokenizer = None
                logger.exception("Could not initialize the ONNX backend.")

        # 4. PyTorch is a fallback, not the preferred Render deployment.
        torch_model_dir = self.model_dir / "distilbert"
        torch_model_paths = [torch_model_dir]

        has_local_torch_model = any(
            path.is_dir() and (path / "config.json").is_file()
            for path in torch_model_paths
        )

        if not has_local_torch_model:
            try:
                from huggingface_hub import snapshot_download

                logger.info(
                    "Downloading PyTorch model files from Hugging Face: %s",
                    hf_repo,
                )
                downloaded_dir = snapshot_download(
                    repo_id=hf_repo,
                    token=hf_token,
                    local_dir=str(torch_model_dir),
                    allow_patterns=[
                        "config.json",
                        "tokenizer.json",
                        "tokenizer_config.json",
                        "vocab.txt",
                        "special_tokens_map.json",
                        "model.safetensors",
                        "pytorch_model.bin",
                    ],
                )
                torch_model_paths = [Path(downloaded_dir)]
            except Exception:
                logger.exception(
                    "Could not download PyTorch model files from Hugging Face."
                )
                torch_model_paths = []

        for model_path in torch_model_paths:
            if (
                not model_path.is_dir()
                or not (model_path / "config.json").is_file()
            ):
                continue

            try:
                import torch
                from transformers import (
                    AutoModelForSequenceClassification,
                    AutoTokenizer,
                )

                tokenizer = AutoTokenizer.from_pretrained(
                    str(model_path),
                    local_files_only=True,
                )
                model = AutoModelForSequenceClassification.from_pretrained(
                    str(model_path),
                    local_files_only=True,
                )

                device = torch.device(
                    "cuda" if torch.cuda.is_available() else "cpu"
                )
                model.to(device)
                model.eval()

                self.onnx_session = None
                self.onnx_tokenizer = tokenizer
                self.torch_model = model
                self.torch_device = device

                logger.info(
                    "Loaded PyTorch DistilBERT model from %s on %s.",
                    model_path,
                    device,
                )
                return

            except Exception:
                logger.exception(
                    "Could not load PyTorch model from %s.",
                    model_path,
                )

        # 5. Keep the service operational without an ML text model.
        self.onnx_session = None
        self.onnx_tokenizer = None
        self.torch_model = None
        self.torch_device = None

        logger.warning(
            "No usable DistilBERT backend found. "
            "Using the urgency-lexicon fallback."
        )

    def _load_tokenizer(self):
        """Load the fine-tuned model's tokenizer, downloading it if required."""
        hf_repo = "tonjar01/phishing-distilbert-onnx"
        hf_token = os.environ.get("HF_TOKEN")
        tokenizer_path = self.model_dir / "distilbert"

        try:
            from transformers import AutoTokenizer

            # First use tokenizer files already bundled with the deployment.
            if (
                tokenizer_path.is_dir()
                and (
                    (tokenizer_path / "tokenizer_config.json").is_file()
                    or (tokenizer_path / "tokenizer.json").is_file()
                    or (tokenizer_path / "vocab.txt").is_file()
                )
            ):
                try:
                    return AutoTokenizer.from_pretrained(
                        str(tokenizer_path),
                        local_files_only=True,
                    )
                except Exception:
                    logger.exception(
                        "Local DistilBERT tokenizer is invalid; "
                        "trying Hugging Face Hub."
                    )

            # Download only tokenizer assets; do not pull PyTorch weights
            # just to run the ONNX backend.
            from huggingface_hub import snapshot_download

            logger.info(
                "Downloading tokenizer files from Hugging Face: %s",
                hf_repo,
            )
            snapshot_download(
                repo_id=hf_repo,
                token=hf_token,
                local_dir=str(tokenizer_path),
                allow_patterns=[
                    "tokenizer.json",
                    "tokenizer_config.json",
                    "vocab.txt",
                    "special_tokens_map.json",
                    "added_tokens.json",
                ],
            )

            return AutoTokenizer.from_pretrained(
                str(tokenizer_path),
                local_files_only=True,
            )

        except Exception:
            logger.exception(
                "Could not load tokenizer from local files or Hugging Face."
            )
            return None

    # ---------------------------------------------------------
    # TEXT CLASSIFICATION
    # ---------------------------------------------------------

    def classify_text_phishing(
        self,
        text: Optional[str],
        subject: Optional[str] = None,
    ) -> Tuple[float, float]:
        """
        Returns:
            (phishing_probability, benign_probability)
        """

        combined = f"{subject or ''} {text or ''}".strip()

        if not combined:
            return 0.0, 1.0

        # ONNX inference
        if (
            self.onnx_session is not None
            and self.onnx_tokenizer is not None
        ):
            try:
                inputs = self.onnx_tokenizer(
                    combined,
                    return_tensors="np",
                    truncation=True,
                    padding=True,
                    max_length=256,
                )

                onnx_inputs = {
                    "input_ids": inputs["input_ids"].astype(
                        np.int64
                    ),
                    "attention_mask": inputs[
                        "attention_mask"
                    ].astype(np.int64),
                }

                logits = self.onnx_session.run(
                    None,
                    onnx_inputs,
                )[0]

                exp_logits = np.exp(
                    logits - np.max(
                        logits,
                        axis=1,
                        keepdims=True,
                    )
                )

                probs = exp_logits / np.sum(
                    exp_logits,
                    axis=1,
                    keepdims=True,
                )

                benign_prob = float(probs[0][0])
                phishing_prob = float(probs[0][1])

                return (
                    round(phishing_prob, 4),
                    round(benign_prob, 4),
                )

            except Exception:
                logger.exception(
                    "ONNX inference failed."
                )

        # PyTorch inference
        if (
            self.torch_model is not None
            and self.onnx_tokenizer is not None
        ):
            try:
                import torch

                inputs = self.onnx_tokenizer(
                    combined,
                    return_tensors="pt",
                    truncation=True,
                    padding=True,
                    max_length=256,
                )

                inputs = {
                    k: v.to(self.torch_device)
                    for k, v in inputs.items()
                }

                with torch.inference_mode():
                    outputs = self.torch_model(**inputs)

                    probs = torch.softmax(
                        outputs.logits,
                        dim=1,
                    ).cpu().numpy()[0]

                benign_prob = float(probs[0])
                phishing_prob = float(probs[1])

                return (
                    round(phishing_prob, 4),
                    round(benign_prob, 4),
                )

            except Exception:
                logger.exception(
                    "PyTorch inference failed."
                )

        # Lexicon fallback
        urgency = self.score_text_urgency(
            text,
            subject,
        )

        return urgency, 1.0 - urgency

    def score_text_urgency(
        self,
        text: Optional[str],
        subject: Optional[str] = None,
    ) -> float:
        """
        Returns normalized text risk in [0, 1].

        Uses DistilBERT when available; otherwise uses lexicon.
        """

        combined = (
            f"{subject or ''} {text or ''}"
        ).lower().strip()

        if not combined:
            return 0.0

        if (
            (
                self.onnx_session is not None
                or self.torch_model is not None
            )
            and self.onnx_tokenizer is not None
        ):
            phishing_prob, _ = (
                self.classify_text_phishing(
                    text,
                    subject,
                )
            )

            return phishing_prob

        score = 0.0
        matched_tokens = 0

        for phrase, weight in URGENCY_LEXICON.items():
            if phrase in combined:
                score += weight
                matched_tokens += 1

        if matched_tokens == 0:
            return 0.05

        normalized = 1.0 / (
            1.0 + math.exp(
                -(score - 3.5) / 1.8
            )
        )

        return round(
            float(np.clip(normalized, 0.0, 1.0)),
            4,
        )

    # ---------------------------------------------------------
    # URL HELPERS
    # ---------------------------------------------------------

    @staticmethod
    def _extract_domain(url: str) -> str:
        """Extract hostname without port."""

        try:
            return (urlparse(url).hostname or "").lower()
        except ValueError:
            return ""

    @staticmethod
    def _empty_url_features() -> Dict[str, float]:
        """Safe feature defaults for email-only analysis."""

        return {
            "is_punycode": 0.0,
            "brand_in_subdomain": 0.0,
            "has_ip_address": 0.0,
            "suspicious_tld": 0.0,
            "has_suspicious_keywords": 0.0,
            "shannon_entropy_domain": 0.0,
        }

    def _is_official_domain(self, domain: str) -> bool:
        """Check configured official domain exceptions."""

        return (
            domain.endswith(".gov.in")
            or domain.endswith(".nic.in")
            or domain == "aicte-india.org"
            or domain.endswith(".aicte-india.org")
        )

    def _score_url(
        self,
        url: str,
    ) -> Tuple[float, Dict[str, Any], List[str]]:
        """Run independent LightGBM URL scoring and heuristics."""

        features, _ = extract_url_features(url)

        feature_vector = extract_lgbm_features(url)

        raw_preds = self.lgbm_model.predict(
            feature_vector,
            predict_disable_shape_check=True,
        )

        url_risk = float(raw_preds[0])
        reasons = []

        if features["is_punycode"] > 0:
            url_risk = max(url_risk, 0.92)
            reasons.append(
                "Punycode internationalized domain detected."
            )

        if features["brand_in_subdomain"] > 0:
            url_risk = max(url_risk, 0.95)
            reasons.append(
                "Institutional brand detected in subdomain "
                "but absent from apex domain."
            )

        if features["has_ip_address"] > 0:
            url_risk = max(url_risk, 0.90)
            reasons.append(
                "Raw IP address used as hostname."
            )

        if (
            features["suspicious_tld"] > 0
            and features["has_suspicious_keywords"] > 0
        ):
            url_risk = max(url_risk, 0.88)
            reasons.append(
                "Suspicious TLD combined with sensitive keywords."
            )

        if features["shannon_entropy_domain"] > 4.2:
            reasons.append(
                "Abnormally high domain Shannon entropy "
                f"({features['shannon_entropy_domain']:.2f})."
            )

        return (
            float(np.clip(url_risk, 0.0, 1.0)),
            features,
            reasons,
        )

    # ---------------------------------------------------------
    # MAIN TRIAGE
    # ---------------------------------------------------------

    def triage(
        self,
        url: Optional[str] = None,
        email_content: Optional[str] = None,
        email_subject: Optional[str] = None,
    ) -> Tuple[
        VerdictType,
        float,
        float,
        Dict[str, Any],
        List[str],
        float,
    ]:
        """
        Performs Layer 2 triage.

        Supports:
            URL-only.
            Email-only (url=None).
            Combined URL + email.

        Returns:
            verdict, risk_score, confidence,
            features, reasons, latency_ms
        """

        start_time = time.perf_counter()
        reasons: List[str] = []

        # Normalize URL input.
        url = (url or "").strip()
        has_url = bool(url)

        has_text = bool(
            (email_content or "").strip()
            or (email_subject or "").strip()
        )

        # Do not classify an empty request.
        if not has_url and not has_text:
            return (
                VerdictType.SUSPICIOUS,
                0.50,
                0.50,
                self._empty_url_features(),
                ["No URL or email content provided for analysis."],
                round(
                    (time.perf_counter() - start_time) * 1000,
                    2,
                ),
            )

        domain = (
            self._extract_domain(url)
            if has_url else ""
        )

        # URL whitelist checks only apply when URL exists.
        # Do not bypass email analysis for a whitelisted URL.
        is_whitelisted = False

        if has_url:
            is_whitelisted = self._is_official_domain(domain)

            if (
                not is_whitelisted
                and self.sqlite_store is not None
            ):
                try:
                    is_whitelisted = (
                        self.sqlite_store.is_whitelisted(domain)
                    )
                except Exception:
                    logger.exception(
                        "Whitelist lookup failed for domain %s",
                        domain,
                    )

        # -----------------------------------------------------
        # URL ANALYSIS
        # -----------------------------------------------------

        if has_url and not is_whitelisted:
            url_risk, features, url_reasons = (
                self._score_url(url)
            )

            reasons.extend(url_reasons)

        elif is_whitelisted:
            url_risk = 0.01
            features = self._empty_url_features()

            reasons.append(
                "URL domain matches an official or whitelisted domain."
            )

        else:
            # Email-only path: skip URL feature extraction.
            url_risk = 0.0
            features = self._empty_url_features()

            reasons.append(
                "Email-only scan: URL classifier skipped."
            )

        # -----------------------------------------------------
        # TEXT ANALYSIS
        # -----------------------------------------------------

        text_risk = 0.0
        text_phishing_prob = 0.0
        text_benign_prob = 1.0

        if has_text:
            (
                text_phishing_prob,
                text_benign_prob,
            ) = self.classify_text_phishing(
                email_content,
                email_subject,
            )

            text_risk = text_phishing_prob

            lexicon_urgency = self.score_text_urgency(
                email_content,
                email_subject,
            )

            if (
                self.onnx_session is None
                and self.torch_model is None
            ):
                text_risk = lexicon_urgency

            if text_phishing_prob > 0.70:
                reasons.append(
                    "DistilBERT detected phishing content "
                    f"(p={text_phishing_prob:.2f})."
                )

            elif lexicon_urgency > 0.70:
                reasons.append(
                    "Urgent or coercive language detected "
                    f"(lexicon={lexicon_urgency:.2f})."
                )

        # -----------------------------------------------------
        # COMBINED RISK
        # -----------------------------------------------------

        if has_text and not has_url:
            # Email-only analysis.
            combined_risk = text_risk

            reasons.append(
                "Email-only analysis: text classification "
                "used without URL model inference."
            )

        elif has_text:
            # URL + email analysis.
            is_placeholder_url = domain in (
                "example.com",
                "www.example.com",
                "example.org",
            )

            if is_placeholder_url or url_risk < 0.15:
                combined_risk = (
                    0.15 * url_risk
                    + 0.85 * text_risk
                )

                reasons.append(
                    "Email content prioritized because "
                    "URL is placeholder or has low URL risk."
                )

            else:
                combined_risk = (
                    0.55 * url_risk
                    + 0.45 * text_risk
                )

        else:
            combined_risk = url_risk

        combined_risk = float(
            np.clip(combined_risk, 0.0, 1.0)
        )

        # -----------------------------------------------------
        # VERDICT
        # -----------------------------------------------------

        high_risk_flags = (
            features["is_punycode"] > 0
            or features["brand_in_subdomain"] > 0
            or features["has_ip_address"] > 0
        )

        if (
            combined_risk <= 0.15
            and features["has_suspicious_keywords"] == 0
            and text_phishing_prob < 0.60
            and not high_risk_flags
        ):
            verdict = VerdictType.BENIGN
            confidence = 0.95

            if not reasons:
                reasons.append(
                    "Low-risk structural and content characteristics."
                )

        elif (
            combined_risk >= 0.75
            or text_phishing_prob >= 0.85
        ):
            verdict = VerdictType.PHISHING

            confidence = (
                max(0.94, text_phishing_prob)
                if has_text else 0.94
            )

            if text_phishing_prob >= 0.85:
                reasons.append(
                    "High-confidence phishing detected by "
                    "text classifier "
                    f"(p={text_phishing_prob:.2f})."
                )

        else:
            verdict = VerdictType.SUSPICIOUS
            confidence = 0.75

            reasons.append(
                "Ambiguous risk signals requiring deeper analysis."
            )

        elapsed_ms = (
            time.perf_counter() - start_time
        ) * 1000.0

        return (
            verdict,
            round(combined_risk, 4),
            confidence,
            features,
            reasons,
            round(elapsed_ms, 2),
        )

    # ---------------------------------------------------------
    # DETAILED TRIAGE
    # ---------------------------------------------------------

    def triage_detailed(
        self,
        url: Optional[str] = None,
        email_content: Optional[str] = None,
        email_subject: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Returns separate independent results for:

            1. LightGBM URL classifier.
            2. DistilBERT text classifier.
            3. Combined gate verdict.

        Email-only scans skip LightGBM inference.
        """

        start = time.perf_counter()

        url = (url or "").strip()
        has_url = bool(url)

        has_text = bool(
            (email_content or "").strip()
            or (email_subject or "").strip()
        )

        if not has_url and not has_text:
            return {
                "lgbm": None,
                "distilbert": None,
                "combined": {
                    "verdict": "SUSPICIOUS",
                    "risk": 0.50,
                    "confidence": 0.50,
                    "reasons": [
                        "No URL or email content provided."
                    ],
                    "latency_ms": round(
                        (time.perf_counter() - start) * 1000,
                        2,
                    ),
                },
            }

        domain = (
            self._extract_domain(url)
            if has_url else ""
        )

        # -----------------------------------------------------
        # URL CLASSIFIER
        # -----------------------------------------------------

        lgbm_result = None
        url_risk = 0.0

        if has_url:
            lgbm_start = time.perf_counter()

            is_whitelisted = self._is_official_domain(domain)

            if (
                not is_whitelisted
                and self.sqlite_store is not None
            ):
                try:
                    is_whitelisted = (
                        self.sqlite_store.is_whitelisted(domain)
                    )
                except Exception:
                    logger.exception(
                        "Whitelist lookup failed."
                    )

            if is_whitelisted:
                url_risk = 0.01
                features = self._empty_url_features()
                lgbm_reasons = [
                    "URL matches official or whitelisted domain."
                ]

            else:
                (
                    url_risk,
                    features,
                    lgbm_reasons,
                ) = self._score_url(url)

            lgbm_latency = (
                time.perf_counter() - lgbm_start
            ) * 1000.0

            url_prediction = (
                "PHISHING"
                if url_risk >= 0.75
                else (
                    "BENIGN"
                    if url_risk <= 0.15
                    else "SUSPICIOUS"
                )
            )

            lgbm_result = {
                "risk": round(url_risk, 4),
                "confidence": 0.90,
                "features": {
                    k: float(v)
                    for k, v in features.items()
                },
                "reasons": lgbm_reasons,
                "latency_ms": round(lgbm_latency, 2),
                "prediction": url_prediction,
            }

        # -----------------------------------------------------
        # TEXT CLASSIFIER
        # -----------------------------------------------------

        distilbert_result = None
        text_risk = 0.0

        if has_text:
            db_start = time.perf_counter()

            phish_prob, benign_prob = (
                self.classify_text_phishing(
                    email_content,
                    email_subject,
                )
            )

            lexicon = (
                self.score_text_urgency(
                    email_content,
                    email_subject,
                )
                if (
                    self.onnx_session is None
                    and self.torch_model is None
                )
                else None
            )

            db_latency = (
                time.perf_counter() - db_start
            ) * 1000.0

            text_risk = (
                lexicon
                if lexicon is not None
                else phish_prob
            )

            model_used = (
                "onnx"
                if self.onnx_session is not None
                else (
                    "pytorch"
                    if self.torch_model is not None
                    else "lexicon"
                )
            )

            text_prediction = (
                "PHISHING"
                if phish_prob >= 0.75
                else (
                    "BENIGN"
                    if phish_prob <= 0.25
                    else "SUSPICIOUS"
                )
            )

            distilbert_result = {
                "phishing_prob": phish_prob,
                "benign_prob": benign_prob,
                "risk": round(text_risk, 4),
                "confidence": max(
                    phish_prob,
                    benign_prob,
                ),
                "reasons": [
                    f"Text classifier prediction: "
                    f"{text_prediction} "
                    f"(p_phish={phish_prob:.2f})"
                ],
                "lexicon_fallback": lexicon,
                "latency_ms": round(db_latency, 2),
                "prediction": text_prediction,
                "model_used": model_used,
            }

        # -----------------------------------------------------
        # COMBINED GATE
        # -----------------------------------------------------

        if has_text and not has_url:
            # Email-only: text score is authoritative.
            combined = text_risk

            combined_reasons = [
                "Email-only analysis: LightGBM URL inference skipped.",
                *distilbert_result["reasons"],
            ]

        elif has_text and has_url:
            is_placeholder = domain in (
                "example.com",
                "www.example.com",
                "example.org",
            )

            if is_placeholder or url_risk < 0.15:
                combined = (
                    0.15 * url_risk
                    + 0.85 * text_risk
                )
            else:
                combined = (
                    0.55 * url_risk
                    + 0.45 * text_risk
                )

            combined_reasons = (
                (lgbm_result["reasons"] if lgbm_result else [])
                + distilbert_result["reasons"]
            )

        else:
            combined = url_risk

            combined_reasons = (
                lgbm_result["reasons"]
                if lgbm_result else []
            )

        combined = float(
            np.clip(combined, 0.0, 1.0)
        )

        # Keep detailed and regular triage thresholds aligned.
        combined_phish_prob = (
            distilbert_result["phishing_prob"]
            if distilbert_result else 0.0
        )

        combined_pred = (
            "PHISHING"
            if (
                combined >= 0.75
                or combined_phish_prob >= 0.85
            )
            else (
                "BENIGN"
                if combined <= 0.15
                and combined_phish_prob < 0.60
                else "SUSPICIOUS"
            )
        )

        total_latency = (
            time.perf_counter() - start
        ) * 1000.0

        return {
            "lgbm": lgbm_result,
            "distilbert": distilbert_result,
            "combined": {
                "verdict": combined_pred,
                "risk": round(combined, 4),
                "confidence": (
                    max(
                        0.94,
                        combined_phish_prob,
                    )
                    if combined_pred == "PHISHING"
                    else 0.90
                ),
                "reasons": combined_reasons,
                "latency_ms": round(total_latency, 2),
            },
        }