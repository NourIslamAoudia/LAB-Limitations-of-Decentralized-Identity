"""
=============================================================
 LAB ÉDUCATIF - ATTAQUE 1 : TRUST MISCONFIGURATION
 VM1 (Ubuntu Server) - Serveur VULNÉRABLE
=============================================================
 Ce serveur a 2 failles critiques :
   1. Il accepte l'algorithme "none" (pas de signature)
   2. Il ne vérifie PAS l'émetteur (issuer) du token
 
 Lancer : python3 server_vulnerable.py
 Port   : 5000
=============================================================
"""

from flask import Flask, request, jsonify
import jwt

app = Flask(__name__)

# ===========================================
#  ENDPOINT VULNÉRABLE - /resource
# ===========================================
@app.route('/resource')
def protected_resource():
    """
    Cette route est censée protéger une ressource.
    MAIS elle ne vérifie ni la signature ni l'émetteur.
    """
    token = request.headers.get('Authorization', '').replace('Bearer ', '')

    if not token:
        return jsonify({"error": "Token manquant. Utilisez: Authorization: Bearer <token>"}), 401

    try:
        # =============================================
        #  VULNÉRABILITÉ 1 : verify_signature = False
        #  → N'importe quel token est accepté, même
        #    sans signature valide (alg: "none")
        #
        #  VULNÉRABILITÉ 2 : pas de vérification "iss"
        #  → Un token émis par un faux IdP est accepté
        # =============================================
        decoded = jwt.decode(
            token,
            options={"verify_signature": False},
            algorithms=["HS256", "none"]
        )

        user = decoded.get("sub", "inconnu")
        role = decoded.get("role", "user")
        issuer = decoded.get("iss", "non spécifié")

        return jsonify({
            "status": "ACCÈS ACCORDÉ",
            "message": f"Bienvenue {user}",
            "role": role,
            "issuer": issuer,
            "données_sensibles": "Numéro de carte: 4532-XXXX-XXXX-1234",
            "note": "Ce serveur est VULNÉRABLE - il n'a pas vérifié votre identité !"
        })

    except Exception as e:
        return jsonify({"error": str(e)}), 401


# ===========================================
#  ENDPOINT INFO - pour voir la config
# ===========================================
@app.route('/')
def info():
    return jsonify({
        "lab": "Attaque 1 - Trust Misconfiguration",
        "status": "VULNÉRABLE",
        "failles": [
            "verify_signature désactivé",
            "algorithme 'none' accepté",
            "issuer non vérifié"
        ],
        "endpoint": "GET /resource (avec header Authorization: Bearer <token>)"
    })


if __name__ == '__main__':
    print("\n" + "=" * 60)
    print("  SERVEUR VULNÉRABLE - Trust Misconfiguration")
    print("  Port: 5000")
    print("  Endpoint: GET /resource")
    print("=" * 60 + "\n")
    app.run(host='0.0.0.0', port=5000, debug=True)
