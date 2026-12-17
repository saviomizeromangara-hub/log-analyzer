# SSH Log Analyzer

Outil Python de détection d'attaques par force brute SSH à partir de
fichiers de logs (`auth.log`).

## Fonctionnalités
- Extraction des échecs et succès de connexion par expressions régulières
- Détection de brute force par **fenêtre glissante** (N échecs en M minutes, par IP)
- Détection de **compromission** : connexion réussie juste après une série d'échecs
- Seuils configurables, export JSON

## Utilisation
```bash
python3 analyzer.py <fichier_log> [-t <seuil>] [-w <minutes>] [-o <fichier.json>]
```

| Argument | Description |
|---|---|
| `<fichier_log>` | **Obligatoire.** Fichier de logs SSH (ex : `/var/log/auth.log`) |
| `-t`, `--threshold` | Nombre d'échecs pour déclencher une alerte (défaut : 5) |
| `-w`, `--window` | Fenêtre de temps en minutes (défaut : 5) |
| `-o`, `--output` | Fichier JSON de sortie |

### Essayer avec des logs simulés
```bash
python3 generate_logs.py
python3 analyzer.py sample_auth.log -o alertes.json
```

## Exemple de sortie
```
60 échecs analysés, 3 IP suspecte(s)

[ALERTE] 203.0.113.5: 22 échecs, comptes: admin, oracle, root, test, ubuntu
[CRITIQUE] 203.0.113.5 connectée en tant que 'root' à 2026-12-16T10:09:55 après 11 échecs
```

## Fonctionnement
Les échecs sont regroupés par IP, puis une fenêtre glissante vérifie si
N échecs tombent dans un intervalle de M minutes. Le critère temporel
distingue un robot (rafale d'essais) d'un utilisateur qui se trompe
occasionnellement.

## Limites
- Format syslog classique uniquement (pas de journald)
- Détection par seuil : une attaque très lente passe sous le radar
- Pas de détection du *password spraying* distribué sur plusieurs IP