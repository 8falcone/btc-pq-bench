# Signatures post-quantiques dans Bitcoin : le mur des 4 MWU et le coût réel de l'agrégation STARK

Rapport technique, 5 décembre 2026. Dépôt `btc-pq-bench`, détail chronologique dans `RESEARCH_LOG.md`.

**Statut des chiffres.** Chaque valeur porte l'une de trois étiquettes : **mesuré** (sortie d'un programme du dépôt, relançable), **démontré** (argument écrit et relu), **estimé** (hypothèse chiffrée, non vérifiée ici). Ce rapport est un prototype d'ingénierie. Le balayage d'antériorité n'est pas fait, et aucune nouveauté n'est revendiquée.

## Résumé

1. Sur de vrais blocs, remplacer chaque signature Bitcoin par une signature FN-DSA-512 (Falcon) fait passer le poids médian de 4,0 à **15,0 à 15,7 MWU** (mesuré). La limite est 4 MWU. Dédupliquer les clés publiques ne retire que 20 % environ. Même avec des clés gratuites, le bloc pèse encore **7,96 MWU**.
2. La vérification n'est pas le problème. FN-DSA-512 vérifie en **34 µs**, plus vite que Schnorr avec `libsecp256k1` (82 µs) sur la même machine (mesuré). **Le goulot est la place.**
3. Nous avons écrit un circuit STARK (AIR winterfell) qui vérifie réellement le cœur arithmétique de FN-DSA-512 : équation polynomiale mod 12289, bornes L∞ et L2.
   - Coût : **57 856 cellules et 112 ms·cœur par signature**, 20 ms sur 8 cœurs (mesuré).
   - Vérification : 36 ms pour 256 signatures, avec une preuve de 121 ko (mesuré).
   - Sept falsifications sont rejetées, et une ablation prouve que la contrainte décisive est bien active (mesuré). La solidité de l'argument est relue (démontré).
4. L'arithmétique d'un bloc entier coûte environ 2 min 20 sur 8 cœurs. **Le hachage SHAKE256 représente 86 à 98 % du coût d'une preuve qui cache la clé** (estimé).
5. Le hachage ne peut pas sortir entièrement du circuit en restant compatible avec la norme FN-DSA tout en cachant la clé. La meilleure architecture standard (C) demande **18 à 54 cœurs pour 10 minutes** de preuve par bloc, et tient sous 4 MWU dans 14 à 19 blocs sur 17 à 20 (estimé sur base mesurée).
6. **Agréger en mempool par paquets de 16 ou 64 signatures fait grossir le bloc** : chaque preuve pèse plus que les témoins qu'elle remplace (mesuré). Sans récursion, l'agrégation par paquets est moins bonne que le prouveur centralisé.

## 1. Le mur des 4 MWU

### 1.1 Banc de vérification (cycle 1, mesuré)

VM 8 vCPU Haswell, Rust 1.100.1 `--release`, crates pur Rust sauf `libsecp256k1`. Bloc simulé de 3 000 signatures, médiane de 5 passes, décodage compris.

| Schéma | clé (o) | signature (o) | µs / signature (1 fil) | bloc 8 fils (ms) |
|---|---|---|---|---|
| Schnorr BIP340, `libsecp256k1` | 32 | 64 | 82,2 | 42,3 |
| Schnorr BIP340, `k256` | 32 | 64 | 127,5 | 50,7 |
| **FN-DSA-512** | 897 | 666 | **34,0** | **15,7** |
| FN-DSA-1024 | 1 793 | 1 280 | 66,0 | 28,8 |
| ML-DSA-44 | 1 312 | 2 420 | 270,5 | 132,2 |
| ML-DSA-65 | 1 952 | 3 309 | 416,9 | 190,4 |
| SLH-DSA-SHA2-128s | 32 | 7 856 | 969,6 | 460,2 |

Contrôles :
- Les tailles sont conformes aux normes FIPS 204, FIPS 205 et au projet FIPS 206.
- Chaque schéma accepte les 3 000 signatures valides et rejette une signature dont le message a été altéré d'un bit.

### 1.2 De vrais blocs (cycles 2 et 3, mesuré)

Deux échantillons, analysés par `tools/blocs.py` :
- **20 blocs consécutifs** (978856 à 978875) ;
- **20 blocs pris un par mois**, d'avril 2025 à novembre 2026, dont 17 pleins.

Le nombre de transactions et le poids de 4 blocs ont été recalculés et trouvés identiques à ceux de l'API mempool.space (second chemin).

| | consécutifs | mensuels |
|---|---|---|
| Entrées par bloc plein (médiane) | 7 864 | 8 188 |
| Entrées par transaction | 2,7 | 2,3 |
| Entrées qui révèlent leur clé dans le bloc | 80 % | 83 % |
| Réutilisation des clés révélées, même bloc (pondérée) | 38,6 % | 38,1 % |
| Poids FN-DSA-512 sans déduplication (médiane) | 15,0 MWU | 15,7 MWU |
| Poids FN-DSA-512, déduplication dans le bloc | 12,2 MWU | 12,6 MWU |
| Poids ML-DSA-44 sans déduplication | 32,0 MWU | 33,4 MWU |

- Le taux de réutilisation de 39 % dans le bloc **tient dans le temps** en moyenne pondérée. Il varie toutefois de 8 % à 98 % d'un bloc à l'autre.
- Un registre global des clés sur une fenêtre de 20 blocs donne 49,5 % sur les blocs consécutifs. Ce chiffre n'a pas pu être revérifié sur l'échantillon mensuel, qui n'est pas consécutif.
- Même avec un registre parfait (clé gratuite), le bloc FN-DSA-512 pèse 7,96 MWU : les **signatures** seules dépassent la limite. Seule une agrégation peut les retirer.

## 2. Le coût mesuré de l'agrégation STARK

### 2.1 Le circuit (mesuré, `src/bin/falcon_air.rs`)

**Énoncé.** Pour chaque signature, h (la clé) et c = HashToPoint(nonce, message) sont publics et s2 est caché. La preuve établit qu'il existe des entiers s2, s1, U, V tels que :
- s2·h + s1 − c = q·U + (x⁵¹² + 1)·V ;
- |s1ᵢ|, |s2ᵢ| ≤ 840 ;
- ‖s1‖² + ‖s2‖² ≤ 34 034 726.

C'est le prédicat de vérification de la crate `fn-dsa` 0.4, hachage exclu.

**Construction.**
- 512 lignes par signature et 99 colonnes. 92 de ces colonnes sont des bits de bornes.
- 7 colonnes auxiliaires portent l'évaluation des polynômes en un point aléatoire α. Ce test de Schwartz-Zippel remplace la NTT.
- Paramètres : winterfell 0.13.1, corps Goldilocks avec extension quadratique, Blake3, facteur d'expansion 8, 32 requêtes. Sécurité conjecturée : 111 bits.

**Contrôles.**
- Le témoin est recalculé par un produit négacyclique entier, indépendant de la NTT de la crate. Le verdict obtenu est identique à celui de `fn-dsa` sur **400 cas sur 400**.
- La trace honnête est acceptée. Elle passe aussi la validation ligne à ligne de winterfell en mode débogage.
- Sept falsifications sont **rejetées** :
  - message altéré ;
  - clé d'un autre signataire ;
  - s2 forgé ;
  - polynôme falsifié (s1 + 1 et U + 1/q dans le corps) ;
  - marge de norme truquée ;
  - s2₀ = 841 ;
  - un coefficient de h public modifié.
- Ablation : si l'on compile sans la borne sur U, le polynôme falsifié est **accepté**. Le rejet vient donc bien de cette borne.
- Dans des lots de 16 à 256 signatures, une seule signature falsifiée fait rejeter tout le lot.

**Solidité (démontré, deux relectures concordantes).**
- α est tiré par le vérifieur après l'engagement de la trace principale. Sa graine inclut les entrées publiques (vérifié dans le code de winterfell).
- Les bornes de s1, s2 et U, ainsi que h et c dans [0, q), bornent chaque coefficient de l'identité par 2³⁶, très loin de p/2. L'égalité vérifiée modulo p est donc une égalité sur Z.
- V n'a pas besoin de borne : ses coefficients sont imposés par ceux de degré ≥ 512 de s2·h, qui sont déjà petits.
- Hypothèses explicites :
  - h et c sont fournis par le vérifieur, dans [0, q) ;
  - si la clé est cachée, il faut ajouter la borne de h, ce qui est compté dans les modèles ;
  - le langage prouvé ne vérifie pas que la signature tient dans son codage compressé, ce qui n'est pas exploitable sans résoudre SIS.

**Mesures.**

| signatures | cellules | preuve, 8 cœurs | vérification | taille de la preuve |
|---|---|---|---|---|
| 1 | 57 856 | 28 ms | 1,3 ms | 63,5 ko |
| 16 | 0,93 M | 275 ms | 3,6 ms | 90,4 ko |
| 64 | 3,7 M | 912 ms | 11,4 ms | 104,8 ko |
| 256 | 14,8 M | 5,0 s | 36,5 ms | 120,8 ko |

Avec 1 fil, une signature coûte 74 ms·cœur à K = 64 et **112 ms·cœur à K = 256**. L'accélération est de 5,5 sur 8 fils.

### 2.2 Le hachage domine (estimé)

Une permutation Keccak-f prouvée coûte environ 63 000 cellules (ordre de grandeur des AIR publiques, non revérifié).

| poste | cellules par signature | statut |
|---|---|---|
| arithmétique (équation et normes) | 57 856 | mesuré |
| borne de h, si la clé est cachée | 14 336 | estimé |
| SHAKE256 de la clé (7 permutations) | ~441 000 | estimé |
| HashToPoint (10 permutations) | ~630 000 | estimé |

Le coût par cellule n'est pas le même d'un circuit à l'autre : 0,34 µs pour notre AIR de degré 2, contre 1,09 µs pour une AIR synthétique de degré 3 (mesuré). Le coût du hachage est donc compté de ×1 à ×3,2 celui de l'arithmétique.

## 3. Architectures viables

### 3.1 Le hachage peut-il sortir du circuit ?

Le nœud peut calculer c = HashToPoint(nonce, μ) en natif s'il connaît le nonce (40 o) et hvk = SHAKE256(clé) (64 o), **sans connaître la clé**. Mais il doit alors savoir que hvk est bien l'empreinte de la clé cachée. Il y a donc trois cas :

| architecture | ce qui reste public par entrée | hachage dans le circuit | conforme à FN-DSA |
|---|---|---|---|
| **A**, clé révélée et dédupliquée | clé (ou référence) et nonce | aucun | oui |
| **B**, tout dans le circuit | ~1 o | 17 permutations | oui |
| **C**, HashToPoint en natif | nonce et hvk (107 o) | 7 permutations, SHAKE(clé) | oui |
| **D**, engagement algébrique de la clé | nonce, hvk et RPO(h) (140 o) | aucun SHAKE | **non** : hvk est déclaré par le propriétaire au lieu d'être recalculé, ce qui demande une analyse cryptographique |

**Réponse.** Sortir tout le hachage du circuit ne coûte que l'arithmétique, environ 2 min 20 par bloc sur 8 cœurs. Mais on ne peut alors cacher la clé qu'en quittant la norme (D). Garder la norme impose de laisser au minimum l'empreinte de la clé dans le circuit (C).

### 3.2 Prouveur centralisé (le mineur)

Les chiffres combinent les mesures (112 ms·cœur par signature arithmétique, efficacité parallèle 0,69, taille de preuve) et les estimations du hachage. Dans chaque case, l'échantillon mensuel vient en premier et les blocs consécutifs entre parenthèses.

| architecture | blocs pleins sous 4 MWU | part des signatures à prouver | cœurs pour une preuve en 10 min | cœurs pour 60 s |
|---|---|---|---|---|
| B | 17/17 (20/20) | 89 % | 39 à 120 | 393 à 1 203 |
| C | 14/17 (19/20) | 97 % | 19 à 54 | 188 à 543 |
| D, non standard | 7/17 (12/20) | 99 % | 3 | 26 |
| A | 2/17 (1/20) | 95 % | 2 | 24 |

- Une preuve qui prend 10 minutes ne convient pas à un mineur, qui doit miner un gabarit à jour. Le chiffre réaliste est plutôt celui de la colonne 60 s : **plusieurs centaines de cœurs** pour les architectures standard qui tiennent sous la limite.
- Le GPU n'a pas été mesuré.
- Une seule preuve de plusieurs milliers de signatures avec Keccak représente des milliards de cellules, donc des centaines de Go de mémoire. Il faudra découper en paquets ou utiliser la récursion, même pour un prouveur central.

### 3.3 Agrégation par paquets en mempool

Des nœuds ou des portefeuilles prouvent des paquets de K signatures avant l'inclusion. Comme winterfell ne fait pas de récursion, chaque paquet garde sa preuve dans le bloc.

| K | taille de la preuve | gain net par paquet (architecture C) | blocs qui passent sous 4 MWU |
|---|---|---|---|
| 16 | 90 ko (mesuré) | **−71 ko** | aucun |
| 64 | 105 ko (mesuré) | **−27 à −34 ko** | aucun |
| 256 | 121 ko (mesuré) | +163 à +192 ko | aucun : les paquets disponibles ne suffisent pas |
| 1 024 | ~137 ko (extrapolé) | +1,0 à +1,1 Mo | C : 0 à 2 blocs sur 20 ; B : 7 sur 17 à 20 |

- Les paquets de 16 ou 64 signatures **alourdissent** le bloc, quelle que soit l'architecture.
- L'agrégation par paquets ne devient utile qu'avec des paquets de l'ordre du millier, ou avec une récursion qui fusionne les preuves en une seule. Le coût de cette récursion n'a pas été mesuré.
- Son seul avantage réel est de **sortir la latence de preuve du chemin critique du mineur**. Le calcul total, lui, reste le même.

## 4. Limites et suite

- **Le hachage est estimé, pas mesuré.** C'est la principale inconnue : il représente 86 à 98 % du coût des architectures B et C. La prochaine mesure à faire est une AIR Keccak-f réelle.
- **Le coût par signature augmente avec la taille du lot** (74 puis 112 ms·cœur, de 64 à 256). Un lot de 7 000 signatures n'a pas été mesuré.
- **Tailles de preuve au-delà de 256 signatures** : extrapolées à raison de 8 ko par doublement. Un circuit Keccak, plus large, aurait des preuves plus grosses.
- **Aucune optimisation du circuit** : les bornes sont des décompositions en bits, alors qu'un argument de recherche de type LogUp les réduirait sans doute fortement (non mesuré). Le facteur d'expansion est resté à 8 pour la comparaison, alors que 4 suffirait.
- **Architecture D** : elle sort de la norme FN-DSA, et sa sécurité (clé liée par un engagement RPO, hvk déclaré) n'est pas analysée.
- **Conversion des blocs** : une entrée vaut une signature. Les multisignatures et les scripts (environ 4 % des entrées) sont donc sous-comptés.
- **Comparaison avec LaBRADOR** : Aardal, Aranha, Boudgoust, Kolby et Takahashi agrègent des signatures Falcon avec LaBRADOR, une preuve sur réseaux euclidiens (« Aggregating Falcon Signatures with LaBRADOR », CRYPTO 2024, ePrint 2024/311, référence confirmée). Sur le plan qualitatif, cette approche reste dans la même famille d'hypothèses (réseaux), sans corps de hachage à émuler pour l'arithmétique. Mais leurs chiffres de taille et de temps **n'ont pas pu être lus** : l'accès au PDF a été refusé. Aucune comparaison chiffrée n'est donc faite ici. C'est la première chose à compléter, avec le balayage des propositions Bitcoin. BIP 360 (« Pay-to-Merkle-Root », Beast, Heilman, Foxen Duke, brouillon) ne propose pas de schéma de signature post-quantique : il retire le chemin par clé de Taproot et renvoie les signatures PQ à une proposition future. Antériorités voisines à lire : agrégation de signatures à base de hachage par STARK (Khaburzaniya, Chalkias, Lewi, Malvai, AsiaCCS 2022, ePrint 2021/1048) et multi-signatures à base de hachage pour Ethereum (Drake, Khovratovich, Kudinov, Wagner, CIC 2025, ePrint 2025/055).
- **Relectures** : le circuit a été relu par un modèle indépendant (Opus). La relecture Fable 5 exigée par le protocole du projet reste à faire.

## Reproduire

```
PATH=$HOME/.cargo/bin:$PATH cargo run --release                     # cycle 1, banc de vérification
python3 -I tools/blocs.py data/blocs/*.bin > data/blocs.json          # cycle 2, blocs consécutifs
python3 -I tools/blocs.py data/blocs-mois/*.bin > data/blocs-mois.json
cargo run --release --bin falcon_air                                  # circuit, contrôles et mesures
cargo run --release --features sans_borne_u --bin falcon_air          # ablation (doit échouer)
SEUL_K=256 RAYON_NUM_THREADS=1 ./target/release/falcon_air            # passage à l'échelle
python3 -I tools/archi.py 112.16 0.69 > data/archi.md                 # architectures
```

Les blocs bruts ne sont pas versionnés. Leurs hauteurs sont listées dans `data/blocs-mois/index.txt` et dans `RESEARCH_LOG.md`.
