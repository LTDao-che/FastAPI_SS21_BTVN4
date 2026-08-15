from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
import jwt
from passlib.context import CryptContext

# Cấu hình kiểm tra băm mật khẩu
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Cấu hình JWT an toàn
SECRET_KEY = "your-very-secure-and-long-secret-key"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

router = APIRouter()

@router.post("/login")
def login(data: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == data.email).first()

    # SỬA LỖI 1 & 5: Dùng verify() kiểm tra hash, gộp chung lỗi để tránh dò quét email
    if not user or not pwd_context.verify(data.password, user.password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Email hoặc mật khẩu không chính xác"
        )

    # SỬA LỖI 4: Thêm trường exp giới hạn thời hạn sống của token
    expire = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    
    # SỬA LỖI 2: Loại bỏ hoàn toàn password khỏi payload, chỉ giữ thông tin định danh
    payload = {
        "sub": user.email,
        "role": user.role,
        "exp": expire
    }

    # SỬA LỖI 3: Dùng secret key an toàn thay vì "123456"
    token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

    return {
        "success": True,
        "access_token": token,
        "token_type": "bearer"
    }