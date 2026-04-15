from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel
from typing import Optional

from database import get_db_connection


app = FastAPI()


class TodoCreate(BaseModel):
    title: str
    description: str


class TodoUpdate(BaseModel):
    title: str
    description: str
    completed: bool


class TodoInDB(BaseModel):
    id: int
    title: str
    description: str
    completed: bool


@app.post("/todos", response_model=TodoInDB, status_code=status.HTTP_201_CREATED)
def create_todo(todo: TodoCreate):
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        "INSERT INTO todos (title, description, completed) VALUES (?, ?, ?);",
        (todo.title, todo.description, False),
    )

    todo_id = cursor.lastrowid

    cursor.execute(
        "SELECT id, title, description, completed FROM todos WHERE id = ?;",
        (todo_id,),
    )
    row = cursor.fetchone()

    conn.commit()
    conn.close()

    return TodoInDB(
        id=row["id"],
        title=row["title"],
        description=row["description"],
        completed=bool(row["completed"]),
    )


@app.get("/todos/{todo_id}", response_model=TodoInDB)
def read_todo(todo_id: int):
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT id, title, description, completed FROM todos WHERE id = ?;",
        (todo_id,),
    )
    row = cursor.fetchone()
    conn.close()

    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Todo not found",
        )

    return TodoInDB(
        id=row["id"],
        title=row["title"],
        description=row["description"],
        completed=bool(row["completed"]),
    )


@app.put("/todos/{todo_id}", response_model=TodoInDB)
def update_todo(todo_id: int, todo: TodoUpdate):
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT id FROM todos WHERE id = ?;",
        (todo_id,),
    )
    exists = cursor.fetchone()
    if exists is None:
        conn.close()
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Todo not found",
        )

    cursor.execute(
        "UPDATE todos SET title = ?, description = ?, completed = ? WHERE id = ?;",
        (todo.title, todo.description, int(todo.completed), todo_id),
    )

    cursor.execute(
        "SELECT id, title, description, completed FROM todos WHERE id = ?;",
        (todo_id,),
    )
    row = cursor.fetchone()

    conn.commit()
    conn.close()

    return TodoInDB(
        id=row["id"],
        title=row["title"],
        description=row["description"],
        completed=bool(row["completed"]),
    )


@app.delete("/todos/{todo_id}")
def delete_todo(todo_id: int):
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT id FROM todos WHERE id = ?;",
        (todo_id,),
    )
    exists = cursor.fetchone()
    if exists is None:
        conn.close()
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Todo not found",
        )

    cursor.execute(
        "DELETE FROM todos WHERE id = ?;",
        (todo_id,),
    )

    conn.commit()
    conn.close()

    return {"message": "Todo deleted successfully"}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)