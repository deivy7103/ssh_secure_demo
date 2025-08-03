import socket
import secrets
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from shared import kdf

print("[Server] Khởi động server...")

# Giai đoạn 1: Khởi tạo kết nối
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind(("localhost", 9999))
server.listen(1)
print("[Server] Đang chờ client kết nối...")

conn, addr = server.accept()
print(f"[Server] Client đã kết nối từ {addr}")

# Giai đoạn 2: Đàm phán thuật toán
algorithm = conn.recv(1024).decode()
print(f"[Server] Thuật toán được client chọn: {algorithm}")
conn.send(b"OK")  # Xác nhận lại

# Giai đoạn 3: Sinh khóa Diffie-Hellman
#tham số công khai
p = 0xFFFFFFFB
g = 5
#khóa riêng
a = secrets.randbelow(p)
#khóa công khai và gửi cho client
A = pow(g, a, p)
conn.send(str(A).encode())
#nhận khóa công khai từ client
B = int(conn.recv(1024).decode())
#tạo khóa chung
shared_secret = pow(B, a, p)
print("[Server] Shared secret DH đã tạo.")

#dùng đúng key_c2s và iv_c2s để giải mã tin nhận được
session_id = b"session123"
keys = kdf(shared_secret.to_bytes(32, 'big'), session_id)
IV_C2S = keys['IV_C2S']
KEY_C2S = keys['Key_C2S']

# Giai đoạn 4: Nhận và giải mã dữ liệu
cipher = Cipher(algorithms.AES(KEY_C2S), modes.CTR(IV_C2S))
decryptor = cipher.decryptor()

encrypted = conn.recv(4096)
print(f"[Server] Nhận dữ liệu mã hóa ({len(encrypted)} bytes)")
decrypted = decryptor.update(encrypted) + decryptor.finalize()

print("[Server] Nội dung đã giải mã:")
print(decrypted.decode())

conn.close()
server.close()
#công nghệ nào tốt hơn.
