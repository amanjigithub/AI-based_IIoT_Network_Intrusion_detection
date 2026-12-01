"""REST API.  uvicorn serve:app --host 0.0.0.0 --port 8000
Env: NIDS_MODEL (default models/nids_model.joblib), NIDS_API_KEY (optional; if set, send header X-API-Key)."""
import os, joblib, pandas as pd
from fastapi import FastAPI, Header, HTTPException
import nids_core  # noqa: F401

MODEL = joblib.load(os.environ.get("NIDS_MODEL", "models/nids_model.joblib"))
KEY = os.environ.get("NIDS_API_KEY")
app = FastAPI(title="AI-Based IIoT NIDS", version="1.0")

@app.get("/health")
def health():
    return {"status": "ok", "classes": MODEL.classes, "features": len(MODEL.prep.columns)}

@app.post("/detect")
def detect(body: dict, x_api_key: str | None = Header(default=None)):
    if KEY and x_api_key != KEY:
        raise HTTPException(401, "invalid API key")
    recs = body.get("records")
    if not isinstance(recs, list) or not recs or len(recs) > 1000:
        raise HTTPException(422, "send {'records': [ {...}, ... ]} with 1..1000 records")
    res = MODEL.detect(pd.DataFrame(recs))
    return {"count": len(res), "alerts": int(res.alert.sum()), "results": res.to_dict(orient="records")}
