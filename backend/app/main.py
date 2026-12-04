
from app.database import test_database_connection
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(
    title="RAVEN API",
    description="Web Deception and Social Engineering Attack Detection and Prevention System",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5500",
        "http://127.0.0.1:5500"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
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

@app.get("/db-health")
def database_health():
    if test_database_connection():
        return {
            "status": "connected",
            "database": "raven",
            "message": "RAVEN database connection successful!"
        }

    return {
        "status": "error",
        "database": "raven",
        "message": "Database connection failed."
    }
@app.get("/api/health")
def health_check():
    return {
        "status": "online",
        "project": "RAVEN",
        "version": "1.0.0",
        "message": "RAVEN backend is working successfully"
    }