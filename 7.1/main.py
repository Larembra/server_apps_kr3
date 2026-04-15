from datetime import datetime, timedelta
from typing import Optional, Dict, List, Literal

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


Role = Literal["admin", "user", "guest"]


class UserInDB(BaseModel):
    username: str
    hashed_password: str
    role: Role


class AuthData(BaseModel):
    username: str
    password: str


class RegisterData(AuthData):
    role: Optional[Role] = "guest"


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"



fake_users_db: Dict[str, UserInDB] = {}


register_requests: Dict[str, List[datetime]] = {}
login_requests: Dict[str, List[datetime]] = {}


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


def get_user_safe(username: str) -> Optional[UserInDB]:
    for stored_username, user in fake_users_db.items():
        if secrets.compare_digest(stored_username, username):
            return user
    return None


def get_current_user(token: str = Depends(oauth2_scheme)) -> UserInDB:
    payload = verify_token(token)
    username = payload.get("sub")
    role = payload.get("role")

    if username is None or role is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token payload",
        )

    user = get_user_safe(username)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
        )

    if user.role != role:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Role mismatch",
        )

    return user


def require_role(*allowed_roles: Role):
    def dependency(current_user: UserInDB = Depends(get_current_user)) -> UserInDB:
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Not enough permissions",
            )
        return current_user

    return dependency


@app.post("/register", status_code=status.HTTP_201_CREATED)
def register(data: RegisterData, request: Request):
    client_id = request.client.host
    rate_limit(register_requests, client_id, limit=1, per_seconds=60)

    existing = get_user_safe(data.username)
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User already exists",
        )

    hashed_password = get_password_hash(data.password)
    user = UserInDB(
        username=data.username,
        hashed_password=hashed_password,
        role=data.role or "guest",
    )
    fake_users_db[data.username] = user

    return {"message": "New user created", "role": user.role}


@app.post("/login", response_model=TokenResponse)
def login(data: AuthData, request: Request):
    client_id = request.client.host
    rate_limit(login_requests, client_id, limit=5, per_seconds=60)

    user = get_user_safe(data.username)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    if not verify_password(data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization failed",
        )

    token = create_access_token({"sub": user.username, "role": user.role})
    return TokenResponse(access_token=token)



@app.get("/protected_resource")
def protected_resource(current_user: UserInDB = Depends(require_role("admin", "user"))):
    return {
        "message": "Access granted to protected_resource",
        "username": current_user.username,
        "role": current_user.role,
    }





@app.post("/admin/create", dependencies=[Depends(require_role("admin"))])
def admin_create():
    return {"message": "Resource created by admin"}


@app.delete("/admin/delete", dependencies=[Depends(require_role("admin"))])
def admin_delete():
    return {"message": "Resource deleted by admin"}



@app.get("/user/read", dependencies=[Depends(require_role("admin", "user"))])
def user_read():
    return {"message": "User can read resource"}


@app.put("/user/update", dependencies=[Depends(require_role("admin", "user"))])
def user_update():
    return {"message": "User updated resource"}



@app.get("/guest/info", dependencies=[Depends(require_role("admin", "user", "guest"))])
def guest_info():
    return {"message": "Guest can read public info"}


if __name__ == "__main__":
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)