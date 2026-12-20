import os
import sys

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from starlette.responses import JSONResponse

PARENT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.abspath(PARENT_DIR))

from rate_limit import SlidingWindowLimiter, client_ip
from schemas import PhishingRequest, PhishingResponse, EmailRequest, EmailResponse, ExplainResponse
import explain
from model import predict_phishing
from ml.phishtank_api import check_url_live
from ml.predict_transformer import predict_phishing as predict_phishing_transformer
from ml.predict_email import predict_email

app = FastAPI(
    title="AI-Powered Phishing Detector",
    description="Detects phishing URLs and emails using a trained ML model",
    version="1.0.0",
)

# Comma-separated browser origins allowed to call the API (e.g. the Chrome
# extension as chrome-extension://<id>). The Dash app calls the API from its
# own server, so it doesn't need CORS.
CORS_ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.environ.get("CORS_ALLOWED_ORIGINS", "http://localhost:8050,http://127.0.0.1:8050").split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ALLOWED_ORIGINS,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

MAX_REQUESTS_PER_WINDOW = int(os.environ.get("RATE_LIMIT_MAX_REQUESTS", "60"))
RATE_LIMIT_SECONDS = 60
# Number of reverse proxies / load balancers in front of the app (0 = none).
TRUSTED_PROXY_COUNT = int(os.environ.get("TRUSTED_PROXY_COUNT", "0"))
limiter = SlidingWindowLimiter(MAX_REQUESTS_PER_WINDOW, RATE_LIMIT_SECONDS)
# /explain/email costs money and time per call, so it gets its own, lower limit on top of the one above.
explain_limiter = SlidingWindowLimiter(int(os.environ.get("EXPLAIN_RATE_LIMIT_MAX_REQUESTS", "10")), RATE_LIMIT_SECONDS)


@app.middleware("http")
async def rate_limit_middleware(request: Request, call_next):
    peer = request.client.host if request.client else None
    key = client_ip(request.headers, peer, TRUSTED_PROXY_COUNT)

    if not limiter.allow(key):
        return JSONResponse(
            status_code=429,
            content={"detail": "Rate limit exceeded. Please try again later."},
            headers={"Retry-After": str(limiter.retry_after(key))},
        )

    return await call_next(request)


@app.get("/")
def root():
    return {"status": "Phishing Detector API is running"}


@app.post("/predict", response_model=PhishingResponse)
def predict(request: PhishingRequest):
    result = predict_phishing(request.text)
    return PhishingResponse(
        input=result["input"],
        is_phishing=result["is_phishing"],
        confidence=result["confidence"],
        reasons=result["reasons"],
    )


@app.post("/predict/transformer", response_model=PhishingResponse)
def predict_transformer(request: PhishingRequest):
    try:
        result = predict_phishing_transformer(request.text)
    except (ImportError, OSError):
        # torch/transformers aren't in the API image and the weights aren't committed.
        raise HTTPException(status_code=503, detail="Transformer model is not available on this server")
    return PhishingResponse(
        input=result["input"],
        is_phishing=result["is_phishing"],
        confidence=result["confidence"],
    )


@app.post("/check-live")
def check_live(request: PhishingRequest):
    result = check_url_live(request.text)
    return result


@app.post("/predict/email", response_model=EmailResponse)
def predict_email_route(request: EmailRequest):
    result = predict_email(request.raw_email)
    return EmailResponse(**result)


@app.post("/explain/email", response_model=ExplainResponse)
def explain_email_route(request: EmailRequest, http_request: Request):
    """Opt-in (EXPLAIN_ENABLED=1). The verdict is the deterministic one; an LLM only writes the explanation."""
    if not explain.enabled():
        raise HTTPException(status_code=404, detail="Explanations are not enabled on this server")

    peer = http_request.client.host if http_request.client else None
    key = client_ip(http_request.headers, peer, TRUSTED_PROXY_COUNT)
    if not explain_limiter.allow(key):
        raise HTTPException(
            status_code=429,
            detail="Explanation rate limit exceeded. Please try again later.",
            headers={"Retry-After": str(explain_limiter.retry_after(key))},
        )

    try:
        client = get_explain_client()
    except explain.ExplainConfigError:
        raise HTTPException(status_code=503, detail="Explanations are enabled but not configured on this server")

    result = predict_email(request.raw_email)
    explanation = explain.explain(client, request.raw_email, result["is_phishing"], result["confidence"], result["reasons"])
    return ExplainResponse(
        is_phishing=result["is_phishing"],
        confidence=result["confidence"],
        reasons=result["reasons"],
        explanation=explanation,
    )


def get_explain_client():
    return explain.client_from_env()
