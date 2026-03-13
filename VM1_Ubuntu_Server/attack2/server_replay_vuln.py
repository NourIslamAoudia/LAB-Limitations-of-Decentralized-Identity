"""
=============================================================
 LAB ÉDUCATIF - ATTAQUE 2 : TOKEN REPLAY
 VM1 (Ubuntu Server) - Serveur VULNÉRABLE au replay
=============================================================
 Ce serveur a 3 failles :
   1. Token avec durée de vie très longue (24h)
   2. Pas d'identifiant unique (jti) dans le token
   3. Pas de liste de révocation / usage unique
 
 Lancer : python3 server_replay_vuln.py
 Port   : 5002
=============================================================
"""

from flask import Flask, request, jsonify
import jwt
import datetime

app = Flask(__name__)

SECRET_KEY = "cle-secrete-du-lab-2024"


# ===========================================
#  LOGIN - Génère un token vulnérable
# ===========================================
@app.route('/login', methods=['POST'])
def login():
    """
    Génère un token JWT pour l'utilisateur.
    VULNÉRABILITÉS :
    - Expiration trop longue (24h)
    - Pas de jti (identifiant unique)
    - Pas de mécanisme anti-replay
    """
    data = request.json or {}
    username = data.get("username", "user1")

    token = jwt.encode({
        "sub": username,
        "role": "user",
        "iss": "https://idp-legitime.lab.local",
        # VULNÉRABILITÉ : expiration trop longue
        "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=24),
        "iat": datetime.datetime.utcnow()
        # VULNÉRABILITÉ : pas de "jti" (JWT ID unique)
    }, SECRET_KEY, algorithm="HS256")

    print(f"[LOGIN] Token généré pour: {username}")
    return jsonify({
        "token": token,
        "user": username,
        "expires_in": "24 heures (TROP LONG !)"
    })


# ===========================================
#  RESSOURCE PROTÉGÉE - Vulnérable au replay
# ===========================================
@app.route('/resource')
def protected_resource():
    """
    Vérifie le token mais ne détecte PAS le replay.
    Le même token peut être utilisé un nombre illimité de fois.
    """
    token = request.headers.get('Authorization', '').replace('Bearer ', '')

    if not token:
        return jsonify({"error": "Token manquant"}), 401

    try:
        # Le token est valide et signé, MAIS :
        # - Pas de vérification d'unicité (jti)
        # - Pas de liste de tokens déjà utilisés
        # - Un attaquant peut réutiliser ce token indéfiniment
        decoded = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])

        user = decoded.get("sub", "inconnu")
        print(f"[ACCÈS] Ressource accédée par: {user}")

        return jsonify({
            "status": "ACCÈS ACCORDÉ",
            "user": user,
            "données_sensibles": {
                "email": f"{user}@entreprise.com",
                "solde_compte": "15,420.00 EUR",
                "derniere_transaction": "Virement 2,500 EUR"
            },
            "note": "Ce token peut être rejoué infiniment !"
        })

    except jwt.ExpiredSignatureError:
        return jsonify({"error": "Token expiré"}), 401
    except Exception as e:
        return jsonify({"error": str(e)}), 401


# ===========================================
#  ENDPOINT pour simuler une action sensible
# ===========================================
@app.route('/transfer', methods=['POST'])
def transfer():
    """Simule un virement — montre le danger du replay."""
    token = request.headers.get('Authorization', '').replace('Bearer ', '')
    data = request.json or {}

    try:
        decoded = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        user = decoded.get("sub")
        amount = data.get("amount", 100)

        print(f"[TRANSFER] {user} → virement de {amount} EUR")
        return jsonify({
            "status": "VIREMENT EFFECTUÉ",
            "de": user,
            "montant": f"{amount} EUR",
            "danger": "Un attaquant pourrait rejouer ce virement !"
        })

    except Exception as e:
        return jsonify({"error": str(e)}), 401


@app.route('/')
def info():
    return jsonify({
        "lab": "Attaque 2 - Token Replay",
        "status": "VULNÉRABLE",
        "failles": [
            "Expiration 24h (trop longue)",
            "Pas de jti (identifiant unique)",
            "Pas de détection de replay"
        ],
        "endpoints": [
            "POST /login     → obtenir un token",
            "GET  /resource  → accéder aux données",
            "POST /transfer  → simuler un virement"
        ]
    })


if __name__ == '__main__':
    print("\n" + "=" * 60)
    print("  SERVEUR VULNÉRABLE AU REPLAY")
    print("  Port: 5002")
    print("  Endpoints: /login, /resource, /transfer")
    print("=" * 60 + "\n")
    app.run(host='0.0.0.0', port=5002, debug=True)
