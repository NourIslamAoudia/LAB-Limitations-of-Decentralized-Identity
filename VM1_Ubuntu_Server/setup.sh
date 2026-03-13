#!/bin/bash
# =============================================================
#  SETUP VM1 - Ubuntu Server
#  Installe les dépendances pour les 2 attaques
# =============================================================

echo "========================================="
echo "  Installation des dépendances VM1"
echo "========================================="

sudo apt update
sudo apt install -y python3 python3-pip

pip3 install flask PyJWT --break-system-packages

echo ""
echo "========================================="
echo "  Installation terminée !"
echo "========================================="
echo ""
echo "  Attaque 1 - Trust Misconfiguration :"
echo "    cd attack1"
echo "    python3 server_vulnerable.py   (port 5000)"
echo "    python3 server_secure.py       (port 5001)"
echo ""
echo "  Attaque 2 - Token Replay :"
echo "    cd attack2"
echo "    python3 server_replay_vuln.py  (port 5002)"
echo "    python3 server_replay_secure.py (port 5003)"
echo ""
echo "  Vérifiez votre IP : ip addr show"
echo "========================================="
