import socket
import secrets
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from shared import kdf

print("[Client] Khởi động client...")

# Giai đoạn 1: Kết nối tới server
client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client.connect(("localhost", 9999))#kết nối tcp đến server đang chạy trên cổng 9999
print("[Client] Kết nối tới server thành công.")

# Giai đoạn 2: Đàm phán thuật toán
client.send(b"aes256-ctr")
ack = client.recv(1024)
print(f"[Client] Phản hồi từ server: {ack.decode()}")

# Giai đoạn 3: Sinh khóa Diffie-Hellman
#tham số công khai
p = 0xFFFFFFFB
g = 5
#khóa riêng
b = secrets.randbelow(p)
#khóa công khai để gửi cho server
B = pow(g, b, p)
#nhận khóa công khai từ server
A = int(client.recv(1024).decode())
#gửi khóa công khai cho server
client.send(str(B).encode())
#tính khóa chung
shared_secret = pow(A, b, p)
print("[Client] Shared secret DH đã tạo.")

#chuỗi định danh phiên
session_id = b"session123"
#dùng kdf để tạo các khóa từ khóa chung
keys = kdf(shared_secret.to_bytes(32, 'big'), session_id)
IV_C2S = keys['IV_C2S']
KEY_C2S = keys['Key_C2S']

# Giai đoạn 4: Mã hóa và gửi dữ liệu
plaintext = b"Nguyen Quang Huy B22DCAT146"
#mã hóa tin bằng AES-CTR với Key_c2s và IV_c2s
cipher = Cipher(algorithms.AES(KEY_C2S), modes.CTR(IV_C2S))
encryptor = cipher.encryptor()
encrypted = encryptor.update(plaintext) + encryptor.finalize()
#gửi tin tới server
client.send(encrypted)
print("[Client] Đã gửi dữ liệu mã hóa đến server.")

client.close()
