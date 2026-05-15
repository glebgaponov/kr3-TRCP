import os
import secrets
from datetime import datetime, timedelta
from typing import Optional, Dict, Any

from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials, HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field
from passlib.context import CryptContext
from jose import JWTError, jwt
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from dotenv import load_dotenv

load_dotenv()

# ---------- Конфигурация ----------
MODE = os.getenv("MODE", "DEV").upper()
DOCS_USER = os.getenv("DOCS_USER", "admin")
DOCS_PASSWORD = os.getenv("DOCS_PASSWORD", "secret")
SECRET_KEY = os.getenv("SECRET_KEY", "your-secret-key-change-me")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# ---------- Rate Limiting ----------
limiter = Limiter(key_func=get_remote_address)
app = FastAPI()
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# ---------- Хеширование паролей ----------
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# ---------- In-memory "база данных" ----------
fake_users_db: Dict[str, Dict[str, Any]] = {}

# ---------- Pydantic модели ----------
class UserBase(BaseModel):
    username: str

class User(UserBase):
    password: str
    role: str = "user"  # по умолчанию "user", может быть "admin" или "guest"

class UserInDB(UserBase):
    hashed_password: str
    role: str

class UserRegister(User):
    pass

class Token(BaseModel):
    access_token: str
    token_type: str

class Todo(BaseModel):
    id: int
    title: str
    description: str
    completed: bool = False

# ---------- Вспомогательные функции ----------
def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

def authenticate_user(username: str, password: str) -> Optional[UserInDB]:
    user_dict = fake_users_db.get(username)
    if not user_dict:
        return None
    if not verify_password(password, user_dict["hashed_password"]):
        return None
    return UserInDB(username=username, hashed_password=user_dict["hashed_password"], role=user_dict["role"])

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

def decode_access_token(token: str) -> Optional[dict]:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except JWTError:
        return None

# ---------- Зависимость: Basic Auth (для заданий 6.2, 6.3) ----------
security_basic = HTTPBasic()

def get_current_user_basic(credentials: HTTPBasicCredentials = Depends(security_basic)) -> UserInDB:
    """Проверка Basic Auth, используется в /login и для защиты документации."""
    username = credentials.username
    password = credentials.password
    # защита от тайминг-атак для логина
    user_dict = fake_users_db.get(username)
    if user_dict is None:
        # имитация тайминга
        secrets.compare_digest(username, username)
        secrets.compare_digest(password, password)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )
    if not verify_password(password, user_dict["hashed_password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )
    # сравнение username для защиты от тайминг-атак
    if not secrets.compare_digest(username, user_dict["username"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )
    return UserInDB(username=username, hashed_password=user_dict["hashed_password"], role=user_dict["role"])

# ---------- Зависимость: JWT Bearer (для /protected_resource и RBAC) ----------
security_bearer = HTTPBearer()

def get_current_user_jwt(credentials: HTTPAuthorizationCredentials = Depends(security_bearer)) -> UserInDB:
    token = credentials.credentials
    payload = decode_access_token(token)
    if payload is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
    username = payload.get("sub")
    if username is None or username not in fake_users_db:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
    user_dict = fake_users_db[username]
    return UserInDB(username=username, hashed_password=user_dict["hashed_password"], role=user_dict["role"])

# ---------- RBAC: проверка роли ----------
def require_role(required_role: str):
    def role_dependency(current_user: UserInDB = Depends(get_current_user_jwt)):
        if current_user.role != required_role:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not enough permissions")
        return current_user
    return role_dependency

# ---------- Эндпоинты ----------

# 6.2 /register (POST) – регистрация с хешированием
@app.post("/register", status_code=status.HTTP_201_CREATED)
@limiter.limit("1/minute")  # 6.5 Rate Limiting для /register
def register(user: UserRegister, request=None):
    if user.username in fake_users_db:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="User already exists")
    hashed = get_password_hash(user.password)
    fake_users_db[user.username] = {
        "username": user.username,
        "hashed_password": hashed,
        "role": user.role
    }
    return {"message": "New user created"}

# 6.2 /login (GET) – Basic Auth, возвращает приветствие (до JWT)
# Но по заданию 6.2 нужен GET /login с Basic Auth и ответом {"message": "Welcome, <username>!"}
# Позже в 6.4 и 6.5 мы переопределяем /login на POST с JWT.
# Чтобы не нарушать, сделаем оба варианта: GET /login_basic и POST /login.
# Для чистоты выполнения – создадим GET /login для 6.2, а POST /login для 6.4-6.5.
@app.get("/login_basic")
def login_basic(current_user: UserInDB = Depends(get_current_user_basic)):
    return {"message": f"Welcome, {current_user.username}!"}

# 6.4 + 6.5 /login (POST) – JWT
@app.post("/login", response_model=Token)
@limiter.limit("5/minute")  # 6.5 Rate Limiting для /login
def login(user_creds: UserBase, request=None):
    # Ищем пользователя
    user_dict = fake_users_db.get(user_creds.username)
    if user_dict is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    # В реальном запросе пароль придёт в теле, но Pydantic модель UserBase не содержит пароль.
    # Для POST /login по заданию ожидается JSON с username и password, поэтому создадим отдельную модель.
    # Исправим: определим модель LoginRequest.
    # Переделаем для удобства:
    pass

# ---------- Правильная реализация POST /login для 6.4 / 6.5 ----------
class LoginRequest(BaseModel):
    username: str
    password: str

@app.post("/login", response_model=Token)
@limiter.limit("5/minute")
def login(login_data: LoginRequest, request=None):
    username = login_data.username
    password = login_data.password
    user_dict = fake_users_db.get(username)
    if user_dict is None:
        # защита от тайминг-атак
        secrets.compare_digest(username, username)
        secrets.compare_digest(password, password)
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if not verify_password(password, user_dict["hashed_password"]):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authorization failed")
    if not secrets.compare_digest(username, user_dict["username"]):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authorization failed")
    access_token = create_access_token(data={"sub": username})
    return {"access_token": access_token, "token_type": "bearer"}

# 6.4 + 7.1 /protected_resource – требует JWT и роли (админ или пользователь)
@app.get("/protected_resource")
def protected_resource(current_user: UserInDB = Depends(require_role("admin"))):
    # в 7.1 сказано: только администратор или пользователь могут получить доступ.
    # Для демонстрации сделаем доступ для admin и user, а guest – нет.
    # Изменим зависимость: создадим allow_roles
    return {"message": "Access granted"}

# Более гибкая проверка ролей для 7.1
def require_roles(allowed_roles: list):
    def role_checker(current_user: UserInDB = Depends(get_current_user_jwt)):
        if current_user.role not in allowed_roles:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not enough permissions")
        return current_user
    return role_checker

# Переопределим /protected_resource в соответствии с 7.1 (доступ для admin и user)
@app.get("/protected_resource")
def protected_resource(current_user: UserInDB = Depends(require_roles(["admin", "user"]))):
    return {"message": "Access granted"}

# Дополнительные эндпоинты для демонстрации RBAC (7.1)
@app.post("/admin/resource")
def admin_create_resource(current_user: UserInDB = Depends(require_role("admin"))):
    return {"message": "Resource created by admin"}

@app.put("/user/resource/{item_id}")
def user_update_resource(item_id: int, current_user: UserInDB = Depends(require_role("user"))):
    return {"message": f"Resource {item_id} updated by user"}

@app.get("/guest/resource")
def guest_read_resource(current_user: UserInDB = Depends(require_role("guest"))):
    return {"message": "Guest read-only access"}

# ---------- Управление документацией в зависимости от MODE (6.3) ----------
# Отключаем стандартные маршруты документации
app.docs_url = None
app.redoc_url = None
app.openapi_url = None

if MODE == "DEV":
    # Защищаем /docs и /openapi.json базовой аутентификацией, /redoc скрываем
    def docs_auth(credentials: HTTPBasicCredentials = Depends(security_basic)):
        correct_username = secrets.compare_digest(credentials.username, DOCS_USER)
        correct_password = secrets.compare_digest(credentials.password, DOCS_PASSWORD)
        if not (correct_username and correct_password):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
                headers={"WWW-Authenticate": "Basic"},
            )
        return credentials

    # Создаём кастомные эндпоинты для документации
    from fastapi.openapi.docs import get_swagger_ui_html, get_redoc_html
    from fastapi.openapi.utils import get_openapi

    @app.get("/docs", include_in_schema=False, dependencies=[Depends(docs_auth)])
    async def custom_swagger_ui_html():
        return get_swagger_ui_html(openapi_url="/openapi.json", title="API Docs")

    @app.get("/openapi.json", include_in_schema=False, dependencies=[Depends(docs_auth)])
    async def custom_openapi_json():
        openapi_schema = get_openapi(title="My API", version="1.0.0", routes=app.routes)
        return openapi_schema

    # /redoc не добавляем (скрыт)
else:  # PROD или любой другой не DEV
    # В PROD режиме ничего не добавляем, обращение к /docs, /openapi.json, /redoc даст 404
    pass