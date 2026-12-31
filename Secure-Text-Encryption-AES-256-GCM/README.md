# Secure Text Encryption and Decryption System

**Algorithm:** AES-256-GCM  
**Key derivation:** PBKDF2 with SHA-256  
**Frontend:** HTML5, CSS3, JavaScript  
**Cryptography:** Browser Web Crypto API  
**Backend/database:** Not required

## Project structure

```text
Secure-Text-Encryption-AES-256-GCM/
├── index.html
├── style.css
├── app.js
└── README.md
```

## Run the project in VS Code

1. Extract the ZIP file.
2. Open the `Secure-Text-Encryption-AES-256-GCM` folder in Visual Studio Code.
3. Install the **Live Server** extension if it is not already installed.
4. Right-click `index.html` and select **Open with Live Server**.
5. The application opens in your browser. The address should use `localhost`.

Do not open the HTML file directly using a `file://` address. Web Crypto API requires a secure context such as `localhost` or HTTPS.

## How to use

### Encrypt
1. Open **Encrypt**.
2. Enter a message and a password of at least 8 characters.
3. Select **Encrypt message**.
4. Copy or download the encrypted JSON package. Keep it exactly as generated.

### Decrypt
1. Open **Decrypt**.
2. Paste the complete encrypted JSON package.
3. Enter the same password.
4. Select **Decrypt message**.

A wrong password or modified ciphertext causes AES-GCM authentication to fail.

## Security design

- A fresh 16-byte random salt and 12-byte random IV are created for each encryption.
- PBKDF2-HMAC-SHA-256 derives a 256-bit AES key from the password.
- AES-GCM uses a 128-bit authentication tag.
- The encrypted package includes the algorithm, KDF settings, salt, IV and ciphertext.
- Passwords are not stored. Plaintext and ciphertext are not stored in activity history.
- Activity history is held in `sessionStorage` and contains only the action and timestamp.

## Important notes

- This is an educational mini-project, not a production security product.
- Use a strong, unique password and keep a backup of the encrypted package.
- Losing the password means the original message cannot be recovered.
- The application supports text only and has no server or database.
- The app uses a Google Fonts import for optional typography; core functionality does not depend on it.
