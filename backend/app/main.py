
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.database import engine
from app.models import Base, User
from app.routes.auth import router as auth_router
from app.database import test_database_connection
from app.config import DATABASE_NAME
from app.database import engine, test_database_connection
from app.models import Base, User, RevokedToken
from app.routes.dashboard import router as dashboard_router
from app.routes.scanner import router as scanner_router
from app.routes.attacks import router as attacks_router

app = FastAPI(
    title="RAVEN API",
    description="Web Deception and Social Engineering Attack Detection and Prevention System",
    version="1.0.0"
)

app.include_router(auth_router)
app.include_router(dashboard_router)
app.include_router(scanner_router)
app.include_router(attacks_router)
Base.metadata.create_all(bind=engine)

# Frontend connection settings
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


@app.get("/api/health")
def api_health_check():
    return {
        "status": "online",
        "project": "RAVEN",
        "version": "1.0.0",
        "message": "RAVEN backend is working successfully"
    }


@app.get("/db-health")
def database_health():
    if test_database_connection():
        return {
            "status": "connected",
            "database": DATABASE_NAME,
            "message": "RAVEN database connection successful!"
        }

    return {
        "status": "error",
        "database": DATABASE_NAME,
        "message": "Database connection failed."
    }
