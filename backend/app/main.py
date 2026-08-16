from fastapi import FastAPI
from app.api.v1 import auth

app = FastAPI(title="CampusBites API", version="1.0.0")

app.include_router(auth.router, prefix="/api/v1/auth", tags=["auth"])

@app.get("/api/v1/health")
async def health_check():
    return {"status": "ok"}
