"""
=============================================================
 LAB ÉDUCATIF - ATTAQUE 2 : TOKEN REPLAY
 VM1 (Ubuntu Server) - Serveur SÉCURISÉ (anti-replay)
=============================================================
 Protections ajoutées :
   1. Token avec durée de vie courte (5 min)
   2. Identifiant unique (jti) dans chaque token
   3. Liste des jti déjà utilisés → usage unique
   4. Endpoint /transfer protégé contre le replay
 
 Lancer : python3 server_replay_secure.py
 Port   : 5003
=============================================================
"""

from flask import Flask, request, jsonify
import jwt
import datetime
import uuid

app = Flask(__name__)

SECRET_KEY = "cle-secrete-du-lab-2024"

# ===========================================
#  STOCKAGE DES TOKENS UTILISÉS
#  (En production : utiliser Redis ou une BDD)
# ===========================================
used_tokens = set()
used_transfer_tokens = set()


# ===========================================
#  LOGIN - Génère un token SÉCURISÉ
# ===========================================
@app.route('/login', methods=['POST'])
def login():
    """
    Génère un token avec :
    - jti : identifiant unique (UUID)
    - exp : courte durée (5 minutes)
    """
    data = request.json or {}
    username = data.get("username", "user1")
    token_id = str(uuid.uuid4())

    token = jwt.encode({
        "sub": username,
        "role": "user",
        "iss": "https://idp-legitime.lab.local",
        "jti": token_id,                    # PROTECTION 1 : ID unique
        "exp": datetime.datetime.utcnow()
              + datetime.timedelta(minutes=5),  # PROTECTION 2 : courte durée
        "iat": datetime.datetime.utcnow()
    }, SECRET_KEY, algorithm="HS256")

    print(f"[LOGIN] Token {token_id[:8]}... généré pour: {username}")
    return jsonify({
        "token": token,
        "user": username,
        "jti": token_id,
        "expires_in": "5 minutes"
    })


# ===========================================
#  RESSOURCE PROTÉGÉE - Anti-replay
# ===========================================
@app.route('/resource')
def protected_resource():
    """
    Vérifie le token ET détecte le replay :
    - Vérifie que le jti n'a jamais été utilisé
    - Marque le jti comme utilisé après accès
    """
    token = request.headers.get('Authorization', '').replace('Bearer ', '')

    if not token:
        return jsonify({"error": "Token manquant"}), 401

    try:
        decoded = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])

        # PROTECTION 3 : Vérifier si le token a déjà été utilisé
        jti = decoded.get("jti")
        if not jti:
            return jsonify({
                "error": "REJETÉ - Token sans identifiant unique (jti)"
            }), 403

        if jti in used_tokens:
            print(f"[REPLAY DÉTECTÉ] Token {jti[:8]}... déjà utilisé !")
            return jsonify({
                "error": "REPLAY DÉTECTÉ",
                "détail": "Ce token a déjà été utilisé",
                "jti": jti
            }), 403

        # Marquer comme utilisé
        used_tokens.add(jti)

        user = decoded.get("sub", "inconnu")
        print(f"[ACCÈS OK] {user} avec token {jti[:8]}...")

        return jsonify({
            "status": "ACCÈS ACCORDÉ (sécurisé)",
            "user": user,
            "jti": jti,
            "données": {
                "email": f"{user}@entreprise.com",
                "solde_compte": "15,420.00 EUR"
            },
            "note": "Ce token ne peut être utilisé qu'UNE SEULE FOIS"
        })

    except jwt.ExpiredSignatureError:
        return jsonify({
            "error": "REJETÉ - Token expiré (durée max: 5 minutes)"
        }), 401
    except Exception as e:
        return jsonify({"error": str(e)}), 401


# ===========================================
#  TRANSFER SÉCURISÉ - Anti-replay aussi
# ===========================================
@app.route('/transfer', methods=['POST'])
def transfer():
    """Virement protégé contre le replay."""
    token = request.headers.get('Authorization', '').replace('Bearer ', '')
    data = request.json or {}

    try:
        decoded = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        jti = decoded.get("jti")

        if jti in used_transfer_tokens:
            return jsonify({
                "error": "REPLAY DÉTECTÉ - Ce virement a déjà été exécuté",
                "jti": jti
            }), 403

        used_transfer_tokens.add(jti)
        user = decoded.get("sub")
        amount = data.get("amount", 100)

        print(f"[TRANSFER OK] {user} → {amount} EUR (token: {jti[:8]}...)")
        return jsonify({
            "status": "VIREMENT EFFECTUÉ (unique)",
            "de": user,
            "montant": f"{amount} EUR",
            "jti": jti,
            "protection": "Ce token ne peut pas être rejoué"
        })

    except jwt.ExpiredSignatureError:
        return jsonify({"error": "Token expiré"}), 401
    except Exception as e:
        return jsonify({"error": str(e)}), 401


# ===========================================
#  STATS - Voir les tokens utilisés
# ===========================================
@app.route('/stats')
def stats():
    return jsonify({
        "tokens_resource_utilisés": len(used_tokens),
        "tokens_transfer_utilisés": len(used_transfer_tokens),
        "liste_jti_resource": list(used_tokens)[-10:],
        "liste_jti_transfer": list(used_transfer_tokens)[-10:]
    })


@app.route('/')
def info():
    return jsonify({
        "lab": "Attaque 2 - Version SÉCURISÉE",
        "status": "PROTÉGÉ",
        "protections": [
            "jti (identifiant unique) obligatoire",
            "Usage unique par token",
            "Expiration courte (5 min)",
            "Détection de replay"
        ],
        "endpoints": [
            "POST /login     → obtenir un token",
            "GET  /resource  → accéder (usage unique)",
            "POST /transfer  → virement (usage unique)",
            "GET  /stats     → voir les tokens utilisés"
        ]
    })


if __name__ == '__main__':
    print("\n" + "=" * 60)
    print("  SERVEUR SÉCURISÉ - Anti-Replay")
    print("  Port: 5003")
    print("  Protections: jti + usage unique + exp courte")
    print("=" * 60 + "\n")
    app.run(host='0.0.0.0', port=5003, debug=True)
