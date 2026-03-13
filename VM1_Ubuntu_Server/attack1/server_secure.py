"""
=============================================================
 LAB ÉDUCATIF - ATTAQUE 1 : TRUST MISCONFIGURATION
 VM1 (Ubuntu Server) - Serveur SÉCURISÉ (correction)
=============================================================
 Ce serveur corrige les 2 failles :
   1. Seul l'algorithme HS256 est accepté (jamais "none")
   2. L'émetteur (issuer) est vérifié
   3. La signature est vérifiée avec une clé secrète
 
 Lancer : python3 server_secure.py
 Port   : 5001
=============================================================
"""

from flask import Flask, request, jsonify
import jwt
import datetime

app = Flask(__name__)

# ===========================================
#  CONFIGURATION SÉCURISÉE
# ===========================================
SECRET_KEY = "cle-secrete-du-lab-2024-ne-pas-partager"
TRUSTED_ISSUER = "https://idp-legitime.lab.local"


# ===========================================
#  ENDPOINT pour générer un token LÉGITIME
# ===========================================
@app.route('/login', methods=['POST'])
def login():
    """Génère un token signé et vérifié pour tester."""
    data = request.json or {}
    username = data.get("username", "user1")

    token = jwt.encode({
        "sub": username,
        "role": "user",
        "iss": TRUSTED_ISSUER,
        "exp": datetime.datetime.utcnow() + datetime.timedelta(minutes=30)
    }, SECRET_KEY, algorithm="HS256")

    return jsonify({
        "token": token,
        "note": "Token légitime signé avec HS256"
    })


# ===========================================
#  ENDPOINT SÉCURISÉ - /resource
# ===========================================
@app.route('/resource')
def protected_resource():
    """
    Cette route vérifie correctement :
    - La signature (avec SECRET_KEY)
    - L'algorithme (seulement HS256)
    - L'émetteur (issuer doit être le bon)
    """
    token = request.headers.get('Authorization', '').replace('Bearer ', '')

    if not token:
        return jsonify({"error": "Token manquant"}), 401

    try:
        # =============================================
        #  CORRECTION 1 : algorithms=["HS256"] uniquement
        #  → "none" est rejeté
        #
        #  CORRECTION 2 : clé secrète pour vérifier la signature
        #  → Un token forgé sera rejeté
        #
        #  CORRECTION 3 : issuer=TRUSTED_ISSUER
        #  → Un token d'un faux IdP sera rejeté
        # =============================================
        decoded = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=["HS256"],
            issuer=TRUSTED_ISSUER
        )

        user = decoded.get("sub", "inconnu")
        role = decoded.get("role", "user")

        return jsonify({
            "status": "ACCÈS ACCORDÉ (sécurisé)",
            "message": f"Bienvenue {user}",
            "role": role,
            "données": "Données protégées correctement"
        })

    except jwt.InvalidIssuerError:
        return jsonify({
            "error": "REJETÉ - Émetteur non autorisé",
            "détail": f"Seul '{TRUSTED_ISSUER}' est accepté"
        }), 403

    except jwt.InvalidSignatureError:
        return jsonify({
            "error": "REJETÉ - Signature invalide",
            "détail": "Le token n'a pas été signé avec la bonne clé"
        }), 401

    except jwt.InvalidAlgorithmError:
        return jsonify({
            "error": "REJETÉ - Algorithme non autorisé",
            "détail": "Seul HS256 est accepté"
        }), 401

    except jwt.ExpiredSignatureError:
        return jsonify({"error": "REJETÉ - Token expiré"}), 401

    except Exception as e:
        return jsonify({"error": f"REJETÉ - {str(e)}"}), 401


@app.route('/')
def info():
    return jsonify({
        "lab": "Attaque 1 - Version SÉCURISÉE",
        "status": "PROTÉGÉ",
        "protections": [
            "Signature vérifiée (HS256 uniquement)",
            "Issuer vérifié",
            "Expiration vérifiée"
        ],
        "endpoints": [
            "POST /login (obtenir un token légitime)",
            "GET /resource (accéder avec un token valide)"
        ]
    })


if __name__ == '__main__':
    print("\n" + "=" * 60)
    print("  SERVEUR SÉCURISÉ - Trust Misconfiguration corrigée")
    print("  Port: 5001")
    print(f"  Issuer autorisé: {TRUSTED_ISSUER}")
    print("=" * 60 + "\n")
    app.run(host='0.0.0.0', port=5001, debug=True)
