from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
import os

os.makedirs("keys", exist_ok=True)

# Génération clé privée
private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)

password = b"secret123"  # mot de passe clé privée

# Sauvegarde clé privée protégée
with open("keys/private_key.pem", "wb") as f:
    f.write(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.BestAvailableEncryption(password)
        )
    )

# Génération clé publique
public_key = private_key.public_key()

with open("keys/public_key.pem", "wb") as f:
    f.write(
        public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )

print("✅ Clés RSA sécurisées générées avec succès")
