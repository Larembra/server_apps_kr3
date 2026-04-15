from datetime import datetime, timedelta
from typing import Optional, Dict, List

import jwt
import secrets
from fastapi import FastAPI, HTTPException, Depends, status, Request
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel
from passlib.context import CryptContext
import uvicorn

SECRET_KEY = "super_secret_key"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

app = FastAPI()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


fake_users_db: Dict[str, str] = {}

register_requests: Dict[str, List[datetime]] = {}
login_requests: Dict[str, List[datetime]] = {}


class AuthData(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


def rate_limit(
    store: Dict[str, List[datetime]],
    key: str,
    limit: int,
    per_seconds: int,
) -> None:
    now = datetime.utcnow()
    window_start = now - timedelta(seconds=per_seconds)

    timestamps = store.get(key, [])
    timestamps = [ts for ts in timestamps if ts > window_start]
    if len(timestamps) >= limit:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many requests",
        )

    timestamps.append(now)
    store[key] = timestamps


def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def verify_token(token: str) -> dict:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
        )


def get_user_hashed_password_safe(username: str) -> Optional[str]:
    for stored_username, stored_hash in fake_users_db.items():
        if secrets.compare_digest(stored_username, username):
            return stored_hash
    return None


@app.post("/register", status_code=status.HTTP_201_CREATED)
def register(data: AuthData, request: Request):
    client_id = request.client.host
    rate_limit(register_requests, client_id, limit=1, per_seconds=60)

    existing_hash = get_user_hashed_password_safe(data.username)
    if existing_hash is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User already exists",
        )

    hashed_password = get_password_hash(data.password)
    fake_users_db[data.username] = hashed_password

    return {"message": "New user created"}


@app.post("/login", response_model=TokenResponse)
def login(data: AuthData, request: Request):
    client_id = request.client.host
    rate_limit(login_requests, client_id, limit=5, per_seconds=60)

    stored_hash = get_user_hashed_password_safe(data.username)
    if stored_hash is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    if not verify_password(data.password, stored_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization failed",
        )

    token = create_access_token({"sub": data.username})
    return TokenResponse(access_token=token)


@app.get("/protected_resource")
def protected_resource(token: str = Depends(oauth2_scheme)):
    payload = verify_token(token)
    username = payload.get("sub")
    if username is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token payload",
        )

    return {"message": "Access granted"}


if __name__ == "__main__":
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)