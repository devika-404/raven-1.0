
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.user import User
from app.models.revoked_token import RevokedToken
from app.schemas.user import (
    UserRegister,
    UserLogin,
    UserResponse,
    UserUpdate,
    TokenResponse
)
from app.security.auth import (
    hash_password,
    verify_password,
    create_access_token,
    get_current_user,
    decode_access_token,
    bearer_scheme
)

router = APIRouter(
    prefix="/api/auth",
    tags=["Authentication"]
)


# USER REGISTRATION
@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED
)
def register_user(
    user_data: UserRegister,
    db: Session = Depends(get_db)
):
    email = str(user_data.email).lower()

    existing_user = db.query(User).filter(
        User.email == email
    ).first()

    if existing_user:
        raise HTTPException(
            status_code=409,
            detail="An account with this email already exists."
        )

    new_user = User(
        full_name=user_data.full_name.strip(),
        email=email,
        password_hash=hash_password(user_data.password)
    )

    try:
        db.add(new_user)
        db.commit()
        db.refresh(new_user)
        return new_user

    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Unable to create the user account."
        )


# USER LOGIN
@router.post("/login", response_model=TokenResponse)
def login_user(
    login_data: UserLogin,
    db: Session = Depends(get_db)
):
    email = str(login_data.email).lower()

    user = db.query(User).filter(
        User.email == email
    ).first()

    if not user or not verify_password(
        login_data.password,
        user.password_hash
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password."
        )

    if not user.is_active:
        raise HTTPException(
            status_code=403,
            detail="This account is inactive."
        )

    return {
        "access_token": create_access_token(user.id),
        "token_type": "bearer"
    }


# VIEW LOGGED-IN USER PROFILE
@router.get("/me", response_model=UserResponse)
def get_profile(
    current_user: User = Depends(get_current_user)
):
    return current_user


# UPDATE LOGGED-IN USER PROFILE
@router.patch("/me", response_model=UserResponse)
def update_profile(
    user_data: UserUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    updates = user_data.model_dump(exclude_unset=True)

    if not updates:
        raise HTTPException(
            status_code=400,
            detail="No profile changes were provided."
        )

    if "full_name" in updates and updates["full_name"] is not None:
        updates["full_name"] = updates["full_name"].strip()

    if "email" in updates and updates["email"] is not None:
        updates["email"] = str(updates["email"]).lower()

        existing_user = db.query(User).filter(
            User.email == updates["email"],
            User.id != current_user.id
        ).first()

        if existing_user:
            raise HTTPException(
                status_code=409,
                detail="This email is already registered."
            )

    try:
        for field, value in updates.items():
            setattr(current_user, field, value)

        db.commit()
        db.refresh(current_user)
        return current_user

    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Unable to update the profile."
        )


# USER LOGOUT / TOKEN REVOCATION
@router.post("/logout")
def logout_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    payload = decode_access_token(credentials.credentials)

    revoked_token = RevokedToken(
        jti=payload["jti"],
        expires_at=datetime.fromtimestamp(
            payload["exp"],
            tz=timezone.utc
        ).replace(tzinfo=None)
    )

    try:
        db.add(revoked_token)
        db.commit()

        return {
            "message": "Logout successful.",
            "status": "logged_out"
        }

    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Unable to complete logout."
        )
