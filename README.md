# AES-128-CBC-ECB

AES Encryption-Decryption Library - For Cipher Block Chaining (CBC) and Electronic CodeBook (ECB)

- My implementation of the 128-bit Advanced Encryption Standard (Rijndael Algorithm) in Python using base functions and os. Includes both CBC and ECB modes.


**AES_Encrypt()**

AES_Encrypt(string: str, key: bytes, cbc: bool) -> ciphertext: bytes, iv: bytes
- Encrypts string argument and returns ciphertext and used initialisation vector as a tuple (ciphertext as index 0, tuple as index 1)
- If CBC mode active (cbc = True), returns iv used as well. iv returns None otherwise.

**AES_Decrypt()**

AES_Decrypt(ciphertext: bytes, key: bytes, iv: bytes, cbc: bool) -> plaintext: str
- Decrypts and returns plaintext in string format.

*Note*
- Key and state use PKCS#7 padding (may not satisfy AES-128 official standards if key is also padded - added mainly for use convenience)
- iv parameter defaults as None and both cbc parameters default as False.

*Version Requirements*
- os.urandom(16) may become defunct in later Python versions.
- Otherwise, any Python version will do.


*Other Notes*
- This was a personal project of interest, seeing how far my skills can go to program a widely used algorithm from scratch.
- Not for professional use. Do not use for high-security means.
