import os
import secrets
from datetime import datetime, timedelta, timezone

import jwt
from dotenv import load_dotenv
from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials, HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from passlib.context import CryptContext
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

import database

load_dotenv()

# ---------- Инициализация ----------
MODE = os.getenv("MODE", "DEV")
DOCS_USER = os.getenv("DOCS_USER", "docsuser")
DOCS_PASSWORD = os.getenv("DOCS_PASSWORD", "docspass")
SECRET_KEY = os.getenv("SECRET_KEY", "defaultsecret")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# ---------- Rate Limiter ----------
limiter = Limiter(key_func=get_remote_address)
app = FastAPI()
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# ---------- База данных ----------
database.init_db()

# ---------- Хэширование ----------
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# ---------- Безопасность ----------
security_basic = HTTPBasic()
security_bearer = HTTPBearer()

# ---------- In-memory fake DB для заданий 6.2-6.3 и 7 (RBAC) ----------
fake_users_db = {}  # username -> {"hashed_password": str, "role": str}
ROLES = {
    "admin": ["create", "read", "update", "delete"],
    "user": ["read", "update"],
    "guest": ["read"]
}

# ---------- Модели Pydantic ----------
class UserBase(BaseModel):
    username: str

class User(UserBase):
    password: str

class UserInDB(UserBase):
    hashed_password: str

class TodoCreate(BaseModel):
    title: str
    description: str | None = None

class TodoUpdate(BaseModel):
    title: str | None = None
    description: str | None = None
    completed: bool | None = None

class RegisterRequest(BaseModel):
    username: str
    password: str

class LoginRequest(BaseModel):
    username: str
    password: str

# ---------- Зависимости аутентификации (6.2, 6.5, 7) ----------
def auth_user_basic(credentials: HTTPBasicCredentials = Depends(security_basic)):
    username = credentials.username
    password = credentials.password
    user = fake_users_db.get(username)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )
    if not pwd_context.verify(password, user["hashed_password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )
    return username

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security_bearer)):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        if username is None or username not in fake_users_db:
            raise HTTPException(status_code=401, detail="Invalid token")
        return username
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

def role_required(required_role: str):
    def role_checker(username: str = Depends(get_current_user)):
        user_role = fake_users_db[username].get("role", "guest")
        if user_role != required_role:
            raise HTTPException(status_code=403, detail="Not enough permissions")
        return username
    return role_checker

# ---------- Задание 6.3 – Защита документации ----------
def basic_auth_for_docs(credentials: HTTPBasicCredentials = Depends(security_basic)):
    correct_username = secrets.compare_digest(credentials.username, DOCS_USER)
    correct_password = secrets.compare_digest(credentials.password, DOCS_PASSWORD)
    if not (correct_username and correct_password):
        raise HTTPException(
            status_code=401,
            detail="Unauthorized",
            headers={"WWW-Authenticate": "Basic"},
        )
    return credentials.username

if MODE == "PROD":
    app.docs_url = None
    app.redoc_url = None
    app.openapi_url = None
elif MODE == "DEV":
    # В DEV – защищаем /docs и /openapi.json, скрываем /redoc
    app.redoc_url = None
    original_openapi = app.openapi
    def protected_openapi():
        return original_openapi()
    app.openapi = protected_openapi
    # Мы переопределим маршруты ниже
else:
    raise ValueError("MODE must be DEV or PROD")

# ---------- Задание 6.2 + 6.3 (регистрация, логин с хешем) ----------
@app.post("/register", status_code=201)
@limiter.limit("1/minute")
async def register(request: RegisterRequest):
    if request.username in fake_users_db:
        raise HTTPException(status_code=409, detail="User already exists")
    hashed = pwd_context.hash(request.password)
    fake_users_db[request.username] = {"hashed_password": hashed, "role": "user"}
    return {"message": "New user created"}

@app.post("/login")
@limiter.limit("5/minute")
async def login(request: LoginRequest):
    user = fake_users_db.get(request.username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if not pwd_context.verify(request.password, user["hashed_password"]):
        raise HTTPException(status_code=401, detail="Authorization failed")
    token = jwt.encode(
        {"sub": request.username, "exp": datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)},
        SECRET_KEY,
        algorithm=ALGORITHM
    )
    return {"access_token": token, "token_type": "bearer"}

# ---------- Задание 6.4 – protected_resource (JWT) ----------
@app.get("/protected_resource")
async def protected_resource(username: str = Depends(get_current_user)):
    return {"message": "Access granted"}

# ---------- Задание 7.1 – RBAC ----------
@app.get("/admin/resource")
async def admin_resource(username: str = Depends(role_required("admin"))):
    return {"message": f"Admin {username} can do everything"}

@app.get("/user/resource")
async def user_resource(username: str = Depends(role_required("user"))):
    return {"message": f"User {username} can read/update"}

@app.get("/guest/resource")
async def guest_resource(username: str = Depends(get_current_user)):
    return {"message": f"Guest {username} read-only"}

# ---------- Задание 8.2 – CRUD Todo (SQLite) ----------
@app.post("/todos", status_code=201)
async def create_todo(todo: TodoCreate):
    with database.get_db_connection() as conn:
        cursor = conn.execute(
            "INSERT INTO todos (title, description) VALUES (?, ?)",
            (todo.title, todo.description)
        )
        conn.commit()
        new_id = cursor.lastrowid
        row = conn.execute("SELECT * FROM todos WHERE id = ?", (new_id,)).fetchone()
        return dict(row)

@app.get("/todos/{todo_id}")
async def get_todo(todo_id: int):
    with database.get_db_connection() as conn:
        row = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Todo not found")
        return dict(row)

@app.put("/todos/{todo_id}")
async def update_todo(todo_id: int, todo: TodoUpdate):
    with database.get_db_connection() as conn:
        existing = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Todo not found")
        new_title = todo.title if todo.title is not None else existing["title"]
        new_desc = todo.description if todo.description is not None else existing["description"]
        new_completed = todo.completed if todo.completed is not None else existing["completed"]
        conn.execute(
            "UPDATE todos SET title = ?, description = ?, completed = ? WHERE id = ?",
            (new_title, new_desc, new_completed, todo_id)
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()
        return dict(updated)

@app.delete("/todos/{todo_id}")
async def delete_todo(todo_id: int):
    with database.get_db_connection() as conn:
        existing = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Todo not found")
        conn.execute("DELETE FROM todos WHERE id = ?", (todo_id,))
        conn.commit()
        return {"message": "Todo deleted successfully"}

# ---------- Задание 6.3 – переопределение /docs и /openapi.json в DEV с аутентификацией ----------
if MODE == "DEV":
    from fastapi.openapi.docs import get_swagger_ui_html
    from fastapi.openapi.utils import get_openapi

    @app.get("/docs", include_in_schema=False)
    async def get_docs(auth=Depends(basic_auth_for_docs)):
        return get_swagger_ui_html(openapi_url="/openapi.json", title="API Docs")

    @app.get("/openapi.json", include_in_schema=False)
    async def get_openapi_json(auth=Depends(basic_auth_for_docs)):
        return get_openapi(title="My API", version="1.0", routes=app.routes)

# ---------- Запуск: uvicorn main:app --reload ----------