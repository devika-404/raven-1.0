
from fastapi import FastAPI

app = FastAPI(
    title="RAVEN API",
    description="Web Deception and Social Engineering Attack Detection and Prevention System",
    version="1.0.0"
)


@app.get("/")
def home():
    return {
        "project": "RAVEN",
        "message": "RAVEN Backend is running successfully!",
        "status": "online"
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "RAVEN Backend"
    }
