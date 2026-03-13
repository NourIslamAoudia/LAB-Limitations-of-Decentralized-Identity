#!/bin/bash
# =============================================================
#  SETUP VM2 - Kali Linux
#  Installe les dépendances pour les 2 attaques
# =============================================================

echo "========================================="
echo "  Installation des dépendances VM2"
echo "========================================="

sudo apt update
sudo apt install -y python3 python3-pip tcpdump

pip3 install requests PyJWT --break-system-packages

echo ""
echo "========================================="
echo "  Installation terminée !"
echo "========================================="
echo ""
echo "  Attaque 1 - Trust Misconfiguration :"
echo "    cd attack1"
echo "    python3 attack_trust.py <IP_VM1>"
echo ""
echo "  Attaque 2 - Token Replay :"
echo "    cd attack2"
echo "    python3 attack_replay.py <IP_VM1>"
echo ""
echo "  Sniffing réseau (optionnel) :"
echo "    sudo tcpdump -i eth0 -A port 5002 | grep Bearer"
echo "========================================="
