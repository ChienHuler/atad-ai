# File: backend/app/main.py
from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from app.core.security import verify_password, create_access_token, get_password_hash
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()

# --- Cấu hình CORS ---
# Cho phép Frontend (localhost:3000) gọi API
origins = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"], # Cho phép mọi phương thức (GET, POST...)
    allow_headers=["*"],
)
# ---------------------

# Giả lập Database (Lưu tạm trong RAM)
# Mật khẩu đã được mã hóa (hash) trước cho an toàn
fake_users_db = {
    "admin": {
        "username": "admin",
        "full_name": "Nguyễn Văn Sếp",
        "hashed_password": get_password_hash("admin123"),
        "role": "manager" # Vai trò Quản lý [cite: 58]
    },
    "staff": {
        "username": "staff",
        "full_name": "Trần Thị Nhân Viên",
        "hashed_password": get_password_hash("staff123"),
        "role": "staff"   # Vai trò Nhân viên
    }
}

# Cấu hình để FastAPI biết lấy Token ở đâu (Header: Authorization)
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

# --- API 1: Đăng nhập & Lấy Token ---
@app.post("/token") # [cite: 47]
async def login(form_data: OAuth2PasswordRequestForm = Depends()):
    user = fake_users_db.get(form_data.username)
    # Kiểm tra user có tồn tại và mật khẩu đúng không
    if not user or not verify_password(form_data.password, user["hashed_password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sai tài khoản hoặc mật khẩu",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    # Nếu đúng, cấp Token chứa thông tin vai trò (Role)
    # [cite: 49] Token chứa sub (tên) và role (vai trò)
    access_token = create_access_token(
        data={"sub": user["username"], "role": user["role"]}
    )
    return {"access_token": access_token, "token_type": "bearer"}

# --- Hàm phụ trợ: Giải mã Token để biết ai đang gọi API ---
async def get_current_user(token: str = Depends(oauth2_scheme)):
    # [cite: 51] Tự động giải mã token
    from jose import jwt, JWTError
    try:
        payload = jwt.decode(token, "chuoi-bi-mat-khong-duoc-tiet-lo", algorithms=["HS256"])
        username: str = payload.get("sub")
        role: str = payload.get("role")
        if username is None:
            raise HTTPException(status_code=401, detail="Token không hợp lệ")
        return {"username": username, "role": role}
    except JWTError:
        raise HTTPException(status_code=401, detail="Token không hợp lệ")

# --- API 2: Khu vực chung (Ai cũng vào được nếu đã đăng nhập) ---
@app.get("/users/me")
async def read_users_me(current_user: dict = Depends(get_current_user)):
    return current_user

# --- API 3: Khu vực VIP (Chỉ Manager mới vào được) - RBAC [cite: 53] ---
@app.get("/admin/salary-report")
async def read_salary_report(current_user: dict = Depends(get_current_user)):
    # Kiểm tra vai trò [cite: 63]
    if current_user["role"] != "manager":
        raise HTTPException(status_code=403, detail="Bạn không đủ quyền xem lương!")
    return {"message": "Báo cáo lương toàn công ty: 10 tỷ VNĐ"}