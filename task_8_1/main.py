from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from database import get_db_connection, init_db

app = FastAPI()

init_db()  # создаём таблицу при старте

class User(BaseModel):
    username: str
    password: str

@app.post("/register", status_code=201)
def register(user: User):
    conn = get_db_connection()
    try:
        conn.execute("INSERT INTO users (username, password) VALUES (?, ?)",
                     (user.username, user.password))
        conn.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Username already exists")
    finally:
        conn.close()
    return {"message": "User registered successfully!"}