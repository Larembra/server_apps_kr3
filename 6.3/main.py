import os
import secrets

from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.openapi.utils import get_openapi
from fastapi.openapi.docs import get_swagger_ui_html
from pydantic import BaseModel
from passlib.context import CryptContext
import uvicorn
from dotenv import load_dotenv


dotenv_file = ".env" if os.path.exists(".env") else ".env.example"
if os.path.exists(dotenv_file):
    load_dotenv(dotenv_file)

MODE = os.getenv("MODE", "DEV").upper()
DOCS_USER = os.getenv("DOCS_USER", "")
DOCS_PASSWORD = os.getenv("DOCS_PASSWORD", "")

security = HTTPBasic()
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


class UserBase(BaseModel):
    username: str


class User(UserBase):
    password: str


class UserInDB(UserBase):
    hashed_password: str


fake_users_db: dict[str, UserInDB] = {}


def get_user_from_db(username: str) -> UserInDB | None:
    return fake_users_db.get(username)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)


def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)


def auth_user(credentials: HTTPBasicCredentials = Depends(security)) -> UserInDB:
    user = get_user_from_db(credentials.username)

    dummy_hash = get_password_hash("dummy_password")
    if user is None:
        secrets.compare_digest(dummy_hash, dummy_hash)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Basic"},
        )

    is_username_correct = secrets.compare_digest(credentials.username, user.username)
    is_password_correct = verify_password(credentials.password, user.hashed_password)

    if not (is_username_correct and is_password_correct):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Basic"},
        )

    return user


def docs_basic_auth(credentials: HTTPBasicCredentials = Depends(security)) -> None:
    if MODE != "DEV":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")

    if not DOCS_USER or not DOCS_PASSWORD:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Docs credentials are not configured",
        )

    is_username_correct = secrets.compare_digest(credentials.username, DOCS_USER)
    is_password_correct = secrets.compare_digest(credentials.password, DOCS_PASSWORD)

    if not (is_username_correct and is_password_correct):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password for docs",
            headers={"WWW-Authenticate": "Basic"},
        )


def create_app() -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.post("/register")
    def register(user: User):
        if get_user_from_db(user.username) is not None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="User already exists",
            )

        hashed_password = get_password_hash(user.password)
        user_in_db = UserInDB(username=user.username, hashed_password=hashed_password)
        fake_users_db[user.username] = user_in_db

        return {"message": f"User {user.username} registered successfully"}

    @app.get("/login")
    def login(current_user: UserInDB = Depends(auth_user)):
        return {"message": f"Welcome, {current_user.username}!"}

    if MODE == "DEV":
        @app.get(
            "/openapi.json",
            include_in_schema=False,
            dependencies=[Depends(docs_basic_auth)],
        )
        def custom_openapi():
            return get_openapi(
                title=app.title,
                version="1.0.0",
                routes=app.routes,
            )

        @app.get(
            "/docs",
            include_in_schema=False,
            dependencies=[Depends(docs_basic_auth)],
        )
        def custom_swagger_ui():
            return get_swagger_ui_html(
                openapi_url="/openapi.json",
                title="Docs",
            )

    if MODE == "PROD":
        @app.get("/docs", include_in_schema=False)
        def docs_404():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Not Found",
            )

        @app.get("/openapi.json", include_in_schema=False)
        def openapi_404():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Not Found",
            )

        @app.get("/redoc", include_in_schema=False)
        def redoc_404():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Not Found",
            )

    return app


app = create_app()


if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host="127.0.0.1",
        port=8000,
        reload=True,
    )