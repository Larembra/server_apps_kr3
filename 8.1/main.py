from fastapi import FastAPI
from pydantic import BaseModel

from database import get_db_connection


app = FastAPI()


class User(BaseModel):
    username: str
    password: str


@app.post("/register")
def register_user(user: User):
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        "INSERT INTO users (username, password) VALUES (?, ?);",
        (user.username, user.password),
    )

    conn.commit()
    conn.close()

    return {"message": "User registered successfully!"}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)