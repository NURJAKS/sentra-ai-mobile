import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, Optional

import requests

logger = logging.getLogger(__name__)

LOCAL_URL_ONNX_MODEL_ID = "protectai/codebert-base-Malicious_URLs-onnx"
LOCAL_SCAM_ONNX_MODEL_ID = "wiiqliw/saq-scam-xlmr"
LOCAL_LLM_MODEL_ID = os.getenv("LOCAL_LLM_MODEL", "qwen2.5:7b")

_MODELS_DIR = Path(__file__).resolve().parent / "models"
URL_ONNX_PATH = Path(os.getenv("LOCAL_ONNX_URL_MODEL_PATH", str(_MODELS_DIR / "codebert_malicious_urls.onnx")))
SCAM_ONNX_PATH = Path(os.getenv("LOCAL_ONNX_SCAM_MODEL_PATH", str(_MODELS_DIR / "saq_scam_xlmr_int8.onnx")))
OLLAMA_BASE_URL = (os.getenv("OLLAMA_BASE_URL") or "http://127.0.0.1:11434").strip().rstrip("/")

_url_onnx_session = None
_scam_onnx_session = None


def _get_onnx_session(model_path: Path, current_session: Any):
    """Lazily initialize an onnxruntime InferenceSession if local weights exist."""
    if current_session is not None:
        return current_session
    if not model_path.exists():
        return None
    try:
        import onnxruntime as ort  # type: ignore

        opts = ort.SessionOptions()
        opts.intra_op_num_threads = int(os.getenv("LOCAL_ONNX_THREADS", "2"))
        return ort.InferenceSession(str(model_path), sess_options=opts, providers=["CPUExecutionProvider"])
    except Exception as e:
        logger.warning(f"[LOCAL AI] Failed to load ONNX model {model_path.name}: {e}")
        return None


def predict_url_phishing_onnx(url: str) -> Optional[Dict[str, Any]]:
    """
    Run local CodeBERT phishing URL classifier (protectai/codebert-base-Malicious_URLs-onnx)
    when ONNX weights are present on disk.
    """
    global _url_onnx_session
    _url_onnx_session = _get_onnx_session(URL_ONNX_PATH, _url_onnx_session)
    if _url_onnx_session is None:
        return None
    try:
        from transformers import AutoTokenizer  # type: ignore
        import numpy as np  # type: ignore

        tokenizer = AutoTokenizer.from_pretrained(str(URL_ONNX_PATH.parent))
        encoded = tokenizer(url, truncation=True, max_length=128, return_tensors="np")
        logits = _url_onnx_session.run(
            None,
            {
                "input_ids": encoded["input_ids"].astype(np.int64),
                "attention_mask": encoded["attention_mask"].astype(np.int64),
            },
        )[0][0]
        exp_logits = np.exp(logits - np.max(logits))
        probs = exp_logits / exp_logits.sum()
        labels = ["phishing", "benign", "defacement", "malware"]
        pred_idx = int(np.argmax(probs))
        phish_prob = float(1.0 - probs[1])
        return {
            "label": labels[pred_idx],
            "risk_percent": int(round(phish_prob * 100)),
            "provider": f"local_onnx:{LOCAL_URL_ONNX_MODEL_ID}",
        }
    except Exception as e:
        logger.warning(f"[LOCAL AI] ONNX URL inference skipped: {e}")
        return None


def call_local_llm_json(prompt: str, timeout: int = 45) -> Optional[str]:
    """
    Fallback to local Qwen2.5-7B-Instruct (via Ollama / llama.cpp HTTP API)
    when cloud LLM providers (Gemini / OpenAI / OpenRouter) fail or hit quota.
    """
    if not OLLAMA_BASE_URL:
        return None
    try:
        resp = requests.post(
            f"{OLLAMA_BASE_URL}/api/chat",
            json={
                "model": LOCAL_LLM_MODEL_ID,
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            "You are Sentra AI Local Cybersecurity Engine. "
                            "Always respond with valid JSON only, no markdown fences."
                        ),
                    },
                    {"role": "user", "content": prompt},
                ],
                "stream": False,
                "format": "json",
                "options": {"temperature": 0.1, "num_predict": 320, "num_ctx": 2048},
            },
            timeout=timeout,
        )
        if resp.status_code != 200:
            return None
        content = ((resp.json().get("message") or {}).get("content") or "").strip()
        if not content:
            return None
        json.loads(content)
        return content
    except Exception as e:
        logger.debug(f"[LOCAL AI] Local LLM endpoint unavailable ({OLLAMA_BASE_URL}): {e}")
        return None


def analyze_payment_local_fallback(url: str, prompt: str) -> Optional[Dict[str, Any]]:
    """
    Combined local fallback for payment/site phishing analysis:
      1. Try local Qwen2.5-7B JSON reasoning if local runtime is active.
      2. Combine/fallback to local CodeBERT ONNX phishing score if weights exist.
    """
    llm_raw = call_local_llm_json(prompt)
    if llm_raw:
        try:
            parsed = json.loads(llm_raw)
            parsed["provider"] = f"local_llm:{LOCAL_LLM_MODEL_ID}"
            return parsed
        except Exception:
            pass

    onnx_res = predict_url_phishing_onnx(url)
    if onnx_res:
        is_bad = onnx_res["label"] in ("phishing", "defacement", "malware") and onnx_res["risk_percent"] >= 55
        return {
            "verdict": "опасно" if is_bad else "безопасно",
            "risk_percent": onnx_res["risk_percent"],
            "explanation": (
                f"Вердикт сформирован локальной нейросетью {LOCAL_URL_ONNX_MODEL_ID} "
                f"(класс: {onnx_res['label']}, уверенность риска: {onnx_res['risk_percent']}%)."
            ),
            "risks": [f"ONNX-классификатор определил категорию угрозы: {onnx_res['label']}"] if is_bad else [],
            "safety_points": [] if is_bad else ["Локальная модель не выявила признаков фишинга в URL"],
            "is_fake": is_bad,
            "provider": onnx_res["provider"],
        }
    return None
