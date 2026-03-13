# Lab : Limitations de l'identité décentralisée

## Architecture du lab

```
VM1 (Ubuntu Server)          VM2 (Kali Linux)
├── setup.sh                 ├── setup.sh
├── attack1/                 ├── attack1/
│   ├── server_vulnerable.py │   └── attack_trust.py
│   └── server_secure.py     └── attack2/
└── attack2/                     └── attack_replay.py
    ├── server_replay_vuln.py
    └── server_replay_secure.py
```

## Prérequis VMware Workstation

1. **VM1** : Ubuntu Server (ou Desktop) — réseau NAT ou Host-Only
2. **VM2** : Kali Linux — même réseau que VM1
3. Vérifiez la connectivité : depuis VM2, `ping <IP_VM1>`

## Installation rapide

**Sur VM1 (Ubuntu) :**
```bash
chmod +x setup.sh && ./setup.sh
```

**Sur VM2 (Kali) :**
```bash
chmod +x setup.sh && ./setup.sh
```

## Attaque 1 : Trust Misconfiguration

**Sur VM1 :**
```bash
cd attack1
python3 server_vulnerable.py    # port 5000
# (dans un autre terminal)
python3 server_secure.py         # port 5001
```

**Sur VM2 :**
```bash
cd attack1
python3 attack_trust.py <IP_VM1>
```

## Attaque 2 : Token Replay

**Sur VM1 :**
```bash
cd attack2
python3 server_replay_vuln.py    # port 5002
# (dans un autre terminal)
python3 server_replay_secure.py  # port 5003
```

**Sur VM2 :**
```bash
cd attack2
python3 attack_replay.py <IP_VM1>
```

## Ports utilisés

| Port | Serveur               | État       |
|------|-----------------------|------------|
| 5000 | Trust — vulnérable    | VULNÉRABLE |
| 5001 | Trust — sécurisé      | PROTÉGÉ    |
| 5002 | Replay — vulnérable   | VULNÉRABLE |
| 5003 | Replay — sécurisé     | PROTÉGÉ    |
