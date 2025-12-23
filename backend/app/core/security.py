# File: backend/app/core/security.py
from datetime import datetime, timedelta
from jose import jwt
from passlib.context import CryptContext

# Cấu hình bảo mật (Trong thực tế nên giấu trong biến môi trường)
SECRET_KEY = "chuoi-bi-mat-khong-duoc-tiet-lo"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Hàm kiểm tra mật khẩu
def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

# Hàm mã hóa mật khẩu (để lưu vào DB sau này)
def get_password_hash(password):
    return pwd_context.hash(password)

# Hàm tạo "Vòng tay" JWT [cite: 49]
def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    # Ghi thêm thời gian hết hạn vào thông tin vòng tay
    to_encode.update({"exp": expire})
    # Ký tên đóng dấu bằng mã bí mật
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt