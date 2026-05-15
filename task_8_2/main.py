from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel
from typing import Optional
from todo_database import get_db_connection, init_todo_db

app = FastAPI()
init_todo_db()

class TodoCreate(BaseModel):
    title: str
    description: Optional[str] = None

class TodoUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    completed: Optional[bool] = None

class TodoResponse(BaseModel):
    id: int
    title: str
    description: Optional[str] = None
    completed: bool

@app.post("/todos", response_model=TodoResponse, status_code=status.HTTP_201_CREATED)
def create_todo(todo: TodoCreate):
    conn = get_db_connection()
    cursor = conn.execute(
        "INSERT INTO todos (title, description) VALUES (?, ?)",
        (todo.title, todo.description)
    )
    conn.commit()
    todo_id = cursor.lastrowid
    row = conn.execute("SELECT id, title, description, completed FROM todos WHERE id = ?", (todo_id,)).fetchone()
    conn.close()
    return dict(row)

@app.get("/todos/{todo_id}", response_model=TodoResponse)
def read_todo(todo_id: int):
    conn = get_db_connection()
    row = conn.execute("SELECT id, title, description, completed FROM todos WHERE id = ?", (todo_id,)).fetchone()
    conn.close()
    if row is None:
        raise HTTPException(status_code=404, detail="Todo not found")
    return dict(row)

@app.put("/todos/{todo_id}", response_model=TodoResponse)
def update_todo(todo_id: int, todo_update: TodoUpdate):
    conn = get_db_connection()
    # Получаем текущие значения
    row = conn.execute("SELECT title, description, completed FROM todos WHERE id = ?", (todo_id,)).fetchone()
    if row is None:
        conn.close()
        raise HTTPException(status_code=404, detail="Todo not found")
    new_title = todo_update.title if todo_update.title is not None else row["title"]
    new_desc = todo_update.description if todo_update.description is not None else row["description"]
    new_completed = todo_update.completed if todo_update.completed is not None else row["completed"]
    conn.execute(
        "UPDATE todos SET title = ?, description = ?, completed = ? WHERE id = ?",
        (new_title, new_desc, new_completed, todo_id)
    )
    conn.commit()
    updated = conn.execute("SELECT id, title, description, completed FROM todos WHERE id = ?", (todo_id,)).fetchone()
    conn.close()
    return dict(updated)

@app.delete("/todos/{todo_id}")
def delete_todo(todo_id: int):
    conn = get_db_connection()
    row = conn.execute("SELECT id FROM todos WHERE id = ?", (todo_id,)).fetchone()
    if row is None:
        conn.close()
        raise HTTPException(status_code=404, detail="Todo not found")
    conn.execute("DELETE FROM todos WHERE id = ?", (todo_id,))
    conn.commit()
    conn.close()
    return {"message": "Todo deleted successfully"}