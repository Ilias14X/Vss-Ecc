> Le code se trouve dans le dossier `Vss_ECC_Latest/Vss-Ecc_Latest/` : exécuter toutes les commandes ci-dessous depuis ce dossier.

# Vss_ECC : partage de secret vérifiable (Shamir + Feldman) sur P-256

Projet de Master Cryptographie et Sécurité de l'Information (Université Mohammed V, Rabat), encadré par Dr Zineb Bakraouy.

Le projet partage un secret (par exemple une clé privée) entre **n** participants. **k** d'entre eux (le seuil) suffisent à le reconstruire, moins de k n'apprennent rien, et chaque participant peut **vérifier sa part** sans connaître le secret. Les engagements publics reposent sur la courbe elliptique **P-256** (secp256r1).

> Code pédagogique : non audité, non constant en temps, à ne pas utiliser en production.

## Ce que fait le code

| Fonction | Où | Rôle |
| --- | --- | --- |
| Courbe P-256 | `curve.py` | Addition, multiplication scalaire, validation de points |
| Partage de Shamir | `vss.py` | Polynôme de degré k−1 sur Z_q, évaluation de Horner, reconstruction par interpolation de Lagrange |
| Engagements de Feldman | `vss.py` | C_j = a_j·G ; vérification s_i·G = Σ i^j·C_j |
| Contrôle des paramètres | `check_params` | Rejette tout couple (k, n) tel que (n−1) mod (k−1) = 0 (le reste doit être non nul) |
| Anti-rejeu | `ReplayGuard` | Une soumission (session, indice, nonce) n'est acceptée qu'une fois |
| Billets d'authentification | `tickets.py`, `consumedHash` du contrat | Jeton à usage unique signé par le dealer ; son hachage est stocké une fois consommé |
| Registre et preuve de fraude | `ledger.py`, `fraud.py` | Journal chaîné et signé ; accusation prouvée par la part signée du dealer |
| Contrat Solidity | `hardhat/contracts/` | Engagements, preuve de fraude, billets, signature ECDSA P-256 vérifiée on-chain |
| Démonstration | `main.py` | Partage, vérification de chaque part, reconstruction du secret |
| Interface web locale | `gui.py`, `web/index.html`, `checks.py` | Contrôle pas à pas et vérifications automatiques, pour la relecture |

## Notations

- k = seuil (noté `t` dans le code), n = nombre de participants, q = ordre du générateur G de P-256, h = 1 = cofacteur.
- Couples acceptés (reste non nul) : (3,4), (3,6), (4,8), (5,10), (10,20), (20,50), (11,22).
  Couples rejetés (reste nul) : (3,5), (5,9), (11,21), (3,7), tout k = 2 (car (n−1) mod 1 = 0) et tout k = n.

## Sécurité

- **Paramètres** : `check_params` rejette tout couple avec (n−1) mod (k−1) = 0, avec contrôle des types et des bornes (2 ≤ k ≤ n, k ≤ 256, n ≤ 1024). Il n'y a pas de mode permissif.
- **Validation de la courbe** : tout point reçu est refusé s'il est hors de [0, p)², égal à l'infini ou hors de la courbe y² = x³ − 3x + b. P-256 a un cofacteur 1 : tout point valide (sauf l'infini) est d'ordre q, donc il n'y a pas de petit sous-groupe à exploiter. Ce contrôle suffit contre l'attaque par courbe invalide. `validate_point(..., full_order_check=True)` ajoute le test q·P = O et devient obligatoire pour une courbe de cofacteur supérieur à 1.
- **RUSTSEC-2024-0398** : cet avis concerne la crate Rust `sharks`, dont les coefficients du polynôme étaient tirés dans [1, 255] au lieu de [0, 255], ce qui permet d'exclure des valeurs quand on repartage un même secret. Ici, `random_coefficient` utilise `secrets.randbelow(q)`, uniforme sur [0, q−1], zéro inclus. Un test le vérifie.
- **Entrées** : `verify_share` renvoie `False` pour une part, un indice ou un engagement invalide, sans exception qui dépendrait du secret.
- **Anti-rejeu** : `ReplayGuard` refuse de rejouer une soumission et lie chaque jeton à une session.

## Installation et lancement

Prérequis : Python 3.10 ou plus.

```bash
# Linux / macOS
./setup.sh

# Windows (PowerShell)
.\setup.ps1
```

Les scripts créent `.venv`, installent `requirements.txt`, lancent les tests et ouvrent VS Code s'il est installé. À la main :

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows : .venv\Scripts\activate
pip install -r requirements.txt
python3 -m pytest -q tests       # 40 tests
python3 main.py                  # démonstration de bout en bout
python3 check.py                 # partage et reconstruction d'un petit secret
```

Sur Windows, si PowerShell refuse le script : `Set-ExecutionPolicy -Scope Process Bypass`.

## Billets d'authentification

En plus de l'anti-rejeu, une authentification exige un **billet** : un jeton signé par le dealer pour (session, titulaire, nonce, expiration). À la consommation, le registre vérifie la signature, la session, le titulaire et l'expiration, puis stocke le **hachage** du billet (`consumed_hash` en Python, `mapping consumedHash` dans le contrat). Un deuxième usage est refusé. Dans le contrat, le titulaire est `msg.sender` : un billet intercepté ne sert à personne d'autre. Le billet est dépensé même si la signature d'authentification est refusée (une tentative par billet).

## Les cinq cas de test

`tests/test_scenarios.py` : (1) nominal, (2) participant malveillant, (3) seuil insuffisant (k − 1 parts), (4) dealer malveillant (part invalide, accusation fausse ou forgée, équivocation, degré trop élevé), (5) traçabilité (journal chaîné, rédaction, altération détectée). Le contrat est testé dans `hardhat/test/registry.test.js`.

## Tests complémentaires

- `tests/test_complementaires.py` (20 tests : 17 passent, 3 `xfail` qui documentent des défauts connus) : bornes du secret, parts et engagements hors normes, propriétés aléatoires, limite de confidentialité de Feldman.
- `hardhat/test/registry_bornes.test.js` (7 tests) : cas limites du contrat et appels hors séquence.
- `timing_test.py` : test de temps constant (Welch) sur le calcul des engagements ; résultat dans `resultats_tests/`.
- `hardhat/scripts/gas.js` : gas pour cinq couples (k, n) et six opérations (vecteurs générés par `hardhat/gen_vectors.py`).

Défauts connus, marqués `xfail(strict=True)` : secret = 0 (C₀ est le point à l'infini, donc aucune part honnête n'est acceptée) ; `verify_share(None, ...)` lève `TypeError` au lieu de renvoyer `False` ; une liste d'engagements vide accepte la part (1, 0).

## Contrat Solidity

```bash
cd hardhat
npm install
python3 gen_vectors.py      # génère test/vectors.json avec le code Python
npx hardhat test            # 13 tests
```

## Interface graphique (pour la relecture)

```bash
python3 gui.py        # puis ouvrir http://127.0.0.1:8765 (s'ouvre seul en général)
```

La page propose six sections : contrôle (k, n), partage avec engagements, vérification de chaque part (avec option « corrompre une part »), reconstruction (y compris avec k − 1 parts), validation d'un point de courbe, et un bouton « Tout vérifier » qui rejoue les contrôles clés et peut lancer les tests pytest. Le serveur écoute seulement sur 127.0.0.1 et n'a aucune dépendance supplémentaire.

## Structure

```
curve.py               P-256, addition, multiplication, validate_point
vss.py                 Shamir, Lagrange, Feldman, check_params, ReplayGuard
main.py                démonstration de bout en bout
check.py               vérification rapide du partage et de la reconstruction
gui.py, checks.py      interface web locale et contrôles automatiques
tickets.py             billets à usage unique
ledger.py, fraud.py    journal chaîné, preuve de fraude
hardhat/               contrat CommitmentRegistry, P256, tests
web/index.html         page de l'interface
tests/test_security.py 40 tests (paramètres, points invalides, Feldman, RUSTSEC, rejeu, billets, cinq cas, interface)
requirements.txt       cryptography, pytest
setup.sh, setup.ps1    création de l'environnement
.vscode/               réglages pytest, lancement et extensions recommandées
```

## Exemple

```python
from curve import P256
from vss import split_secret, generate_feldman_commitments, verify_share, reconstruct_secret

k, n = 3, 6                                         # (6-1) mod (3-1) = 1, non nul : accepté
coeffs, shares = split_secret(424242, k, n, P256.n)
commitments = generate_feldman_commitments(coeffs, P256, P256.G)

assert all(verify_share(s, commitments, P256, P256.G, n) for s in shares)
assert reconstruct_secret([shares[0], shares[2], shares[4]], P256.n) == 424242
```

## Limites

- Les engagements de Feldman cachent le secret seulement computationnellement (Q = d·G est public).
- L'arithmétique modulaire est en entiers Python, donc non constante en temps.
- Le dealer connaît le secret par construction.
- Ce dépôt contient la partie cryptographique. Les modules suivants sont prévus, pas encore ici : engagements de Pedersen, signature ECDSA, registre public (blockchain), interface.

## Feuille de route

1. Engagements de Pedersen (confidentialité parfaite) et benchmark Feldman contre Pedersen.
2. Authentification par signature ECDSA avec le secret reconstruit.
3. Registre public : engagements publiés, preuve de fraude, disqualification du dealer.
4. Interface pour le dealer et les participants.

## Références

- A. Shamir, « How to Share a Secret », 1979.
- P. Feldman, « A Practical Scheme for Non-interactive Verifiable Secret Sharing », 1987.
- T. Pedersen, « Non-Interactive and Information-Theoretic Secure Verifiable Secret Sharing », 1991.
- RFC 6979 (ECDSA déterministe) ; FIPS 186-5 (paramètres de P-256).
- RUSTSEC-2024-0398 : biais des coefficients dans la crate `sharks`.
