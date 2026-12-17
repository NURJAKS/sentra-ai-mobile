"""
Sentra AI — Live Local Neural Scam Classifier (wiiqliw/saq-scam-xlmr, INT8 ONNX).

Runs XLM-RoBERTa fine-tuned on ~73.5k KZ / RU / EN scam messages directly on CPU
via onnxruntime + HuggingFace tokenizers (zero PyTorch required in production).
Typical inference latency on Oracle ARM64 CPU: ~20-45 ms.
"""

import logging
import os
import time
from pathlib import Path
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)

_DEFAULT_MODEL_DIR = Path(__file__).resolve().parent / "models" / "saq"
SAQ_MODEL_DIR = Path(os.getenv("SAQ_ONNX_MODEL_DIR", str(_DEFAULT_MODEL_DIR)))
SAQ_ONNX_FILE = SAQ_MODEL_DIR / "saq_scam_int8.onnx"
SAQ_TOKENIZER_FILE = SAQ_MODEL_DIR / "tokenizer.json"

_session = None
_tokenizer = None
_load_attempted = False


def _ensure_loaded() -> bool:
    global _session, _tokenizer, _load_attempted
    if _session is not None and _tokenizer is not None:
        return True
    if _load_attempted:
        return False
    _load_attempted = True

    if not SAQ_ONNX_FILE.exists() or not SAQ_TOKENIZER_FILE.exists():
        logger.info(f"[SAQ ONNX] Weights not found at {SAQ_ONNX_FILE}; running without local ONNX layer.")
        return False

    try:
        import onnxruntime as ort
        from tokenizers import Tokenizer

        t0 = time.time()
        tok = Tokenizer.from_file(str(SAQ_TOKENIZER_FILE))
        tok.enable_truncation(max_length=128)

        opts = ort.SessionOptions()
        opts.intra_op_num_threads = int(os.getenv("SAQ_ONNX_THREADS", "2"))
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL

        sess = ort.InferenceSession(
            str(SAQ_ONNX_FILE),
            sess_options=opts,
            providers=["CPUExecutionProvider"],
        )
        _tokenizer = tok
        _session = sess
        logger.info(
            f"[SAQ ONNX] Loaded wiiqliw/saq-scam-xlmr INT8 ONNX in {(time.time() - t0):.2f}s"
        )
        return True
    except Exception as e:
        logger.warning(f"[SAQ ONNX] Failed to initialize local ONNX session: {e}")
        return False


def predict_saq_scam(text: str) -> Optional[Dict[str, Any]]:
    """
    Score an SMS / WhatsApp / Telegram message using wiiqliw/saq-scam-xlmr INT8 ONNX.
    Labels from model config: {0: 'safe', 1: 'scam'}.
    """
    clean = (text or "").strip()
    if not clean or not _ensure_loaded():
        return None

    try:
        import numpy as np

        t0 = time.time()
        enc = _tokenizer.encode(clean)
        input_ids = np.array([enc.ids], dtype=np.int64)
        attention_mask = np.array([enc.attention_mask], dtype=np.int64)

        logits = _session.run(
            None,
            {"input_ids": input_ids, "attention_mask": attention_mask},
        )[0][0]

        shifted = logits - np.max(logits)
        probs = np.exp(shifted) / np.sum(np.exp(shifted))
        safe_prob = float(probs[0])
        scam_prob = float(probs[1])
        risk_percent = int(round(scam_prob * 100))
        latency_ms = int(round((time.time() - t0) * 1000))

        return {
            "label": "scam" if scam_prob >= 0.5 else "safe",
            "scam_prob": round(scam_prob, 4),
            "safe_prob": round(safe_prob, 4),
            "risk_percent": risk_percent,
            "latency_ms": latency_ms,
            "model": "wiiqliw/saq-scam-xlmr-onnx-int8",
        }
    except Exception as e:
        logger.warning(f"[SAQ ONNX] Inference error: {e}")
        return None
