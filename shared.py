import hashlib

#sinh các khóa và IV từ khóa bí mật chung để dùng trong giải mã và mã hóa.
def kdf(shared_secret: bytes, session_id: bytes):
    def derive(key_type: bytes):
        return hashlib.sha256(shared_secret + key_type + session_id).digest()

    IV_C2S  = derive(b'A')[:16]
    Key_C2S = derive(b'C')

    print("[+] [KDF] IV_C2S:", IV_C2S.hex())
    print("[+] [KDF] Key_C2S:", Key_C2S.hex())

    return {
        'IV_C2S': IV_C2S,
        'Key_C2S': Key_C2S,
    }
