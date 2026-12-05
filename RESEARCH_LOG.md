# RESEARCH_LOG, btc-pq-bench

Machine : VM 8 vCPU Intel Haswell, Rust 1.100.1, `--release`, `target-cpu=native`.
Editeur de liens : `zig cc` 0.14.1 via `~/bin/zigcc` (pas de gcc sur la VM).
Relancer : `PATH=$HOME/.cargo/bin:$PATH cargo run --release` (environ 2 min 30).

## Crates (toutes pur Rust, aucune primitive maison)

| Role | Crate | Norme |
|---|---|---|
| Reference | `k256` 0.14 (schnorr), pur Rust | BIP340 |
| Reference Bitcoin Core | `secp256k1` 0.33 (bindings C de libsecp256k1, compile par `zig cc`) | BIP340 |
| Reseau euclidien | `ml-dsa` 0.1.2 (RustCrypto) | FIPS 204 |
| Reseau NTRU | `fn-dsa` 0.4 (T. Pornin) | FIPS 206 (projet) |
| Hachage | `slh-dsa` 0.2 (RustCrypto) | FIPS 205 |

Les crates `pqcrypto-*` restent ecartees : `zig cc` compile du C, mais les implementations pur Rust suffisent.
`~/bin/zigcc` sert aussi de `CC` et `~/bin/zigar` de `AR` (declares dans `.cargo/config.toml`).

## Cycle 1, tableau de reference (05/12/2026)

Bloc simule : 2 000 transactions, 3 000 signatures (1,5 entree par transaction, 2 sorties).
Verification mesuree depuis les octets bruts, decodage de la cle et de la signature compris.
Mediane de 5 passes.

| Schema | pk (o) | sig (o) | bloc (Mo) | poids (MWU, limite 4) | tx tenant dans 4 MWU | verif 1 fil (ms) | verif 8 fils (ms) | us/sig |
|---|---|---|---|---|---|---|---|---|
| Schnorr BIP340, k256 | 32 | 64 | 0,52 | 1,47 | ~5 440 | 382,5 | 50,7 | 127,5 |
| **Schnorr BIP340, libsecp256k1** (ajout du 05/12) | 32 | 64 | 0,52 | 1,47 | ~5 440 | 246,7 | 42,3 | 82,2 |
| ML-DSA-44 | 1 312 | 2 420 | 11,54 | 12,49 | ~640 | 811,6 | 132,2 | 270,5 |
| ML-DSA-65 | 1 952 | 3 309 | 16,12 | 17,07 | ~470 | 1 250,7 | 190,4 | 416,9 |
| **FN-DSA-512** | 897 | 666 | 5,03 | 5,98 | ~1 340 | **101,9** | **15,7** | **34,0** |
| FN-DSA-1024 | 1 793 | 1 280 | 9,56 | 10,51 | ~760 | 198,1 | 28,8 | 66,0 |
| SLH-DSA-SHA2-128s | 32 | 7 856 | 24,00 | 24,95 | ~320 | 2 908,9 | 460,2 | 969,6 |
| SLH-DSA-SHA2-128f | 32 | 17 088 | 51,70 | 52,64 | ~150 | 8 582,4 | 1 095,6 | 2 860,8 |

### Controles

- Tailles de cle et de signature : identiques aux valeurs des normes FIPS 204, 205 et au projet 206 (second chemin, independant du code).
- Controle positif : chaque schema rejette une signature dont le message a ete altere d'un bit, et accepte les 3 000 signatures valides.

### Hypotheses de poids (a discuter)

- Hors temoin : 80 o d'en-tete de bloc, 10,5 o par transaction, 41 o par entree, 43 o par sortie.
- Schnorr : cle dans la sortie Taproot (32 o), le temoin ne porte que la signature.
- Schemas PQ : la sortie engage une empreinte de 32 o, le temoin revele cle publique et signature.
  SLH-DSA a une cle de 32 o seulement, qu'on pourrait mettre dans la sortie comme Taproot (gain de 33 o par entree, negligeable).
- Le poids suit le calcul segwit : hors temoin x 4, temoin x 1. Aucune remise supplementaire n'est supposee pour le temoin PQ.
- « tx tenant dans 4 MWU » est une regle de trois (2 000 x 4 / poids), approximation.

### Lecture des chiffres

- **Le goulot est la place, pas le CPU.** Meme en un seul fil, FN-DSA-512 verifie le bloc en 0,1 s, plus vite que Schnorr avec `libsecp256k1` (0,25 s). Mais un bloc PQ de 2 000 transactions depasse la limite de 4 MWU de 1,5 fois (FN-DSA-512) a 13 fois (SLH-DSA-128f).
- **FN-DSA-512** est le meilleur compromis mesure : temoin le plus petit (1 563 o + varints), verification la plus rapide. Son point faible connu, la signature (echantillonnage gaussien en flottant), ne touche pas les noeuds qui verifient.
- **ML-DSA-44** : temoin 2,4 fois plus gros que FN-DSA-512 et verification 8 fois plus lente dans cette implementation.
- **SLH-DSA** : hypotheses de securite minimales (hachage seul), mais signature 12 fois plus grosse que FN-DSA-512 et verification 30 fois plus lente. A garder en secours, pas en usage courant.
- Le multi-fil gagne 6,5 a 8 sur 8 vCPU : la verification par entree est parfaitement parallele.

### Risques et limites (mesure, pas demonstre)

- Les temps dependent de l'implementation. Mesure du 05/12 : `libsecp256k1` (Bitcoin Core) verifie en 82 us, `k256` en 128 us, sur cette VM Haswell. Les 40 a 50 us souvent cites viennent de processeurs recents ; non verifie ici. FN-DSA-512 (34 us) reste 2,4 fois plus rapide que la reference Bitcoin Core, ML-DSA-44 3,3 fois plus lent.
- `ml-dsa` 0.1.2 n'a pas d'AVX2 ; une implementation optimisee serait sans doute 2 a 3 fois plus rapide (non mesure).
- SLH-DSA : 256 (128s) et 1 024 (128f) signatures distinctes seulement, reprises en tourniquet jusqu'a 3 000, parce que signer coute cher. Aucune mise en cache cote verification, le temps mesure reste celui de 3 000 verifications completes.
- 64 cles distinctes par schema, reutilisees : sans effet sur le temps de verification (cle decodee a chaque verification).
- VM partagee : quelques pourcents de bruit attendus entre deux executions.

## Cycle 2, prototype 1 : deduplication des cles publiques sur de vrais blocs (05/12/2026)

Outil : `tools/blocs.py` (relancer : `python3 -I tools/blocs.py data/blocs/*.bin > data/blocs.json`).
Donnees : 20 blocs consecutifs 978856 a 978875, bruts, telecharges sur mempool.space (`data/blocs/`).

**Second chemin (loi 2)** : nombre de transactions et poids recalcules par notre analyseur = valeurs de l'API mempool.space, a l'unite pres, sur les blocs 978856 (1 508 tx, 3 993 643 WU) et 978875 (3 401 tx, 3 993 496 WU).

### Ce que sont les vrais blocs (mesure)

- 3 022 transactions et 8 151 entrees par bloc en moyenne, soit **3,3 entrees par transaction** (et non 1,5 comme suppose au cycle 1 : le cycle 1 sous-estime donc le probleme).
- Types d'entree : P2WPKH 58,7 %, P2PKH 15,9 %, P2TR par cle 14,9 %, P2SH-P2WPKH 5,6 %, P2WSH et autres 2,3 %, P2TR par script 1,4 %, divers 1,2 %.
- 81 % des entrees revelent leur cle publique dans le bloc (P2WPKH, P2PKH, P2SH-P2WPKH). Les 19 % restants (Taproot surtout) ont la cle dans la sortie depensee, hors du bloc : leur reutilisation n'est pas mesurable ici.

### Reutilisation des cles revelees (mesure)

| Portee de la deduplication | Part des entrees dont la cle est deja connue |
|---|---|
| Meme transaction | 18,4 % |
| Meme bloc | 38,9 % (de 19,7 % a 78,3 % selon le bloc) |
| Fenetre glissante, 10 a 19 blocs precedents + bloc courant | 49,5 % |

La fenetre de 20 blocs est une borne basse d'un registre global (cles deja publiees depuis la genese) : plus la fenetre est longue, plus le taux monte.

### Poids d'un vrai bloc converti en PQ (memes transactions, chaque entree = une signature PQ)

Reference d'une cle deja connue : 4 octets (index), plus 1 octet de longueur. « Strict » : deduplication seulement sur les entrees a cle revelee. « Extrapole » : meme taux applique aux 19 % non mesures.

| Variante | FN-DSA-512 (MWU) | ML-DSA-44 (MWU) |
|---|---|---|
| Bloc reel d'aujourd'hui (Schnorr et ECDSA) | 3,99 | 3,99 |
| PQ sans deduplication | 15,29 | 32,97 |
| Dedup meme transaction, strict / extrapole | 14,23 / 13,95 | 31,42 / 31,01 |
| Dedup meme bloc, strict / extrapole | 13,04 / 12,49 | 29,67 / 28,87 |
| Registre sur fenetre de 20 blocs, strict / extrapole | 12,73 / 12,08 | 29,23 / 28,27 |
| **Plancher : cle publique gratuite (100 % dedupliquee)** | **7,96** | **22,25** |

Transactions de ces blocs tenant dans 4 MWU (sur 3 022) : FN-DSA-512 806 sans dedup, 1 064 avec registre, 1 536 au plancher ; ML-DSA-44 376, 450, 556.

### Separation cle publique / temoin

- Mettre la cle dans la sortie (comme Taproot) est **pire** : la sortie est hors temoin, comptee x 4. Pour FN-DSA-512, 897 o coutent 3 588 WU en sortie contre 897 WU en temoin. La sortie doit n'engager qu'une empreinte de 32 o (hypothese retenue partout).
- Un registre de cles (la cle est publiee une fois, puis citee par index) est la seule separation utile : c'est la ligne « fenetre » ci-dessus.

### Lecture

- **La deduplication des cles ne suffit pas.** Meme avec un registre parfait, la cle gratuite, le bloc FN-DSA-512 pese encore 7,96 MWU, deux fois la limite. Avec ML-DSA-44, plus de cinq fois.
- Le mur restant, ce sont les **signatures** : 666 o x 8 151 entrees = 5,5 Mo de temoin pour FN-DSA-512. Seule l'agregation (prototype 2) peut l'attaquer.
- Gain realiste de la deduplication : 21 % du poids (15,29 a 12,08 MWU) pour FN-DSA-512, 14 % pour ML-DSA-44.

### Limites

- Conversion « une entree = une signature PQ » : les multisignatures P2WSH et les scripts Taproot (3,7 % des entrees) sont comptes comme une seule signature, ce qui sous-estime leur cout.
- La reutilisation d'aujourd'hui depend de pratiques (adresses reutilisees par les plateformes d'echange, consolidations) qu'un passage au PQ pourrait changer dans les deux sens.
- 20 blocs du meme jour : periode de frais faibles probable (blocs pleins de consolidations a 3,3 entrees par transaction). A rejouer sur d'autres periodes.

## Cycle 2, prototype 2 : agregation par preuve STARK, seuil de 4 MWU (05/12/2026)

Statut : **cout du prouveur MESURE, cout d'une verification de signature dans la preuve ESTIME**. Aucune signature n'est encore prouvee dans un STARK ; c'est l'objet du cycle 3.

### Mesure : prouveur STARK standard (`src/bin/stark.rs`, `cargo run --release --bin stark`)

winterfell 0.13.1, corps Goldilocks, extension quadratique, Blake3-256, blowup 8, 32 requetes, grinding 16, pliage FRI 8, 8 fils.
AIR synthetique : 32 colonnes, transition x -> x^3 + c (degre 3). Securite conjecturee : 111 bits.
Ecrit par un sous-agent, **relance par la session principale** : memes chiffres a quelques pourcents. Controle positif : une preuve presentee avec une assertion fausse est rejetee, aux 7 tailles.

| Lignes | Cellules | Preuve (ms, 8 fils) | Verif (ms) | Taille preuve (o) |
|---|---|---|---|---|
| 2^14 | 0,5 M | 586 | 1,2 | 61 458 |
| 2^16 | 2,1 M | 2 136 | 2,2 | 75 966 |
| 2^18 | 8,4 M | 8 988 | 2,7 | 94 720 |
| 2^20 | 33,6 M | 36 385 | 2,3 | 106 723 |

Cout lineaire : **environ 1,09 us par cellule** sur 8 vCPU. La preuve grossit de ~8 ko par doublement : environ 110 ko a 2^20 lignes, hypothese prudente de **200 ko** pour un bloc entier.

### Estimation : cellules pour verifier une signature dans la preuve

Le cout est domine par le hachage standard (SHAKE / Keccak-f) qu'il faut refaire dans la preuve. Ordre de grandeur retenu : ~63 000 cellules par permutation Keccak-f (AIR Keccak publiques type Plonky3, environ 2 600 colonnes x 24 lignes ; **non reverifie**).

| | Hachage | Arithmetique | Si la cle est prouvee aussi (empreinte SHAKE de la cle) | Total |
|---|---|---|---|---|
| FN-DSA-512 | ~10 permutations (hash-to-point) | ~20 k cellules | +7 permutations | **~1,1 M cellules** |
| ML-DSA-44 | ~85 permutations (ExpandA surtout) | ~60 k cellules | +10 permutations | **~6,0 M cellules** |

Incertitude : facteur 2 a 3 dans les deux sens. Aucune primitive maison : le hachage reste celui des normes.

### Deux variantes d'agregation

- **A, signatures seules agregees** (cle revelee et dedupliquee comme au prototype 1) : **ne repasse jamais sous 4 MWU**. Meme avec toutes les signatures retirees, le bloc reel garde 6,82 MWU (FN-DSA-512) ou 8,71 MWU (ML-DSA-44) : les cles PQ, meme dedupliquees, plus le reste des transactions.
- **B, signature et cle prouvees** : la preuve montre que chaque cle cachee a la bonne empreinte (celle engagee dans la sortie) et que sa signature est valide. Le temoin de l'entree disparait.

### Seuil de la variante B (mesure x estimation)

Seuil = nombre de signatures a mettre dans la preuve pour que le bloc tienne dans 4 MWU, preuve de 200 ko comprise. Temps = seuil x cellules par signature x 1,09 us, sur 8 vCPU.

| Schema | Bloc | Entrees | Seuil | Temps de preuve, 8 vCPU | En blocs de 10 min |
|---|---|---|---|---|---|
| FN-DSA-512 | reel moyen (20 blocs) | 8 151 | **7 041 (86 %)** | 8 343 s, ~2 h 20 | 13,9 |
| FN-DSA-512 | simule du cycle 1 | 3 000 | 1 389 (46 %) | 1 645 s | 2,7 |
| ML-DSA-44 | reel moyen | 8 151 | 7 738 (95 %) | 50 800 s, ~14 h | 84,7 |
| ML-DSA-44 | simule du cycle 1 | 3 000 | 2 324 (77 %) | 15 258 s | 25,4 |

Formules : seuil = (W_registre - 4 MWU + P) / w, avec w le temoin moyen d'une entree une fois la cle dedupliquee (registre sur 20 blocs, extrapole) ; W_registre vient du prototype 1 ; P = 200 ko.

### Lecture

- **Seule l'agregation qui cache aussi la cle publique fait passer sous 4 MWU.** Agreger les seules signatures ne suffit jamais sur de vrais blocs.
- Sur un vrai bloc, il faut prouver ~86 % des signatures FN-DSA-512. Sur 8 vCPU, cela prend ~14 intervalles de bloc : il faudrait de l'ordre de **15 a 30 fois plus de calcul** (une centaine a deux cents coeurs, ou un GPU) pour tenir 10 min. A la portee d'un mineur, pas d'un utilisateur.
- ML-DSA-44 coute ~6 fois plus a prouver (ExpandA) : **FN-DSA-512 reste le meilleur candidat pour l'agregation**.
- La verification de la preuve est quasi gratuite (~2 ms), ce qui protege les noeuds.

### Risques et limites

- Le nombre de cellules par signature est **estime, pas mesure**. C'est le chiffre a etablir au cycle 3 en prouvant pour de vrai un hash-to-point FN-DSA (SHAKE256) dans une AIR.
- L'AIR synthetique (32 colonnes, degre 3) n'a pas la forme d'une AIR Keccak (milliers de colonnes) ; le cout par cellule peut changer.
- Une seule preuve de 2^28 lignes n'est pas realiste en memoire : il faudra une recursion ou un repliage, avec son propre surcout (non mesure).
- Pistes d'agregation non-STARK a balayer avant le cycle 3 : agregation de signatures Falcon par preuve sur reseaux euclidiens (LaBRADOR, Aardal et al., CRYPTO 2024, **reference a verifier**), et la litterature Bitcoin PQ (BIP-360 et propositions voisines). Balayage d'anteriorite non fait.

## Cycle 3, etape 1 : AIR reelle du coeur de verification FN-DSA-512 (05/12/2026)

Code : `src/bin/falcon_air.rs` (`cargo run --release --bin falcon_air`, environ 1 min ; `quick` pour 20 echantillons et K <= 16).
Sortie brute : `data/cycle3_air.md`. Memes options de preuve qu'au cycle 2 (winterfell 0.13.1, Goldilocks, extension quadratique, Blake3, blowup 8, 32 requetes, grinding 16), 111 bits conjectures.

### Enonce prouve (et ce qu'il ne couvre pas)

Pour chaque signature k, h_k (cle, en coefficients) et c_k (= HashToPoint du nonce et du message) sont **publics**, s2_k est **cache**. La preuve montre qu'il existe s2, s1, U, V entiers avec :
- s2*h + s1 - c = q*U + (x^512 + 1)*V (equation de verification, sur Z) ;
- |s1_i| <= 840 et |s2_i| <= 840 (borne L-infini appliquee par fn-dsa 0.4, `codec::B_INF`) ;
- ||s1||^2 + ||s2||^2 <= 34 034 726 (`mq::SQBETA[9]`).

C'est exactement le predicat de `verify_inner` de la crate, **hachage SHAKE256 exclu** : c est recalcule hors du circuit par le verifieur, a partir du nonce public (40 o). Ce circuit cache donc la signature mais pas la cle : c'est la brique arithmetique, pas encore la variante B du cycle 2.

### Construction

- 512 lignes par signature, la ligne i porte le coefficient de degre 511 - i. 99 colonnes principales : h, s2, c, s1, U, V, norme cumulee, puis 92 colonnes de bits (s1 + 840 et 840 - s1 sur 11 bits chacun, idem s2, U + 2^21 sur 22 bits, marge SQBETA - norme sur 26 bits). 7 colonnes auxiliaires dans l'extension : evaluations de Horner des six polynomes et puissances de alpha.
- Pas de NTT dans le circuit : l'egalite polynomiale est testee en un point alpha de l'extension quadratique, tire apres l'engagement de la trace principale (Schwartz-Zippel, erreur <= 1022 / p^2 par signature). h et c publics sont lies par des assertions sur les accumulateurs de Horner, recalcules par le verifieur.
- Pourquoi c'est sain (argument **redige, non relu**, a faire confirmer) : les bornes de s2, s1, U et h public dans [0, q) bornent chaque coefficient de l'egalite par 2^36, tres loin de p / 2 ; l'egalite modulo p est donc une egalite sur Z. V n'a pas besoin de decomposition : ses coefficients sont forces egaux a ceux de degre >= 512 de s2*h, deja bornes.
- **La borne de U est indispensable** : sans elle, n'importe quel s1 passe en posant U = (s2*h + s1 - c - (x^n+1)V) / q dans le corps. C'est le controle d) ci-dessous, et l'ablation le confirme.

### Controles (loi 1 : chaque detecteur valide sur un cas positif)

- **Second chemin** : temoin calcule par produit d'ecole negacyclique en entiers (independant de la NTT de la crate), verdict norme + bornes compare a `fn-dsa` : **400 / 400 identiques** (200 valides acceptees, 200 messages alteres rejetes).
- Trace honnete : acceptee. En mode debogage, la validation ligne a ligne de winterfell (`trace.validate`, toutes contraintes et assertions) **passe**.
- Rejetes, tous par le verifieur (`constraint evaluations over the out-of-domain frame are inconsistent`) : a) message altere ; b) cle d'un autre signataire ; c) signature forgee (s2 aleatoire, |s2| <= 100, s1 calcule honnetement) ; d) polynome falsifie : s1 + 1 avec ses bits et la marge recalcules, U + 1/q dans le corps ; e) bits de marge forces a 1 ; f) s2_0 = 841 ; g) un coefficient de h public modifie d'une unite.
- **Ablation** (`SANS_BORNE_U=1`, decomposition de U retiree) : le cas d) est alors **accepte**. Le rejet vient donc bien de la borne de U et pas d'un defaut quelconque.
- Lots de K = 1, 16, 64, 256 : une seule signature falsifiee (cas d) au milieu du lot fait rejeter tout le lot, a chaque taille.

### Mesures (mediane de 3, 8 vCPU)

| K signatures | lignes | cellules (principales + aux en base) | preuve (ms) | ms / signature | verif (ms) | preuve (o) | o / signature |
|---|---|---|---|---|---|---|---|
| 1 | 512 | 57 856 | 28 | 28 | 1,3 | 63 498 | 63 498 |
| 16 | 8 192 | 925 696 | 275 | 17,2 | 3,6 | 90 394 | 5 650 |
| 64 | 32 768 | 3 702 784 | 912 | 14,3 | 11,4 | 104 764 | 1 637 |
| 256 | 131 072 | 14 811 136 | 5 041 | 19,7 | 36,5 | 120 842 | 472 |

- **57 856 cellules par signature**, mesure, contre ~20 000 estimees au cycle 2 : facteur 2,9, dans la marge annoncee. 92 colonnes sur 99 sont des bits de bornes.
- 0,25 a 0,34 us par cellule, trois fois moins que l'AIR synthetique du cycle 2 (1,09 us, contraintes de degre 3 contre 2 ici) : **le cout par cellule depend de la forme de l'AIR**, il ne se transporte pas d'un circuit a l'autre.
- La verification croit avec K (0,14 ms par signature) parce que h et c sont des entrees publiques que le verifieur replie par Horner.
- A K = 256, la preuve coute 472 o par signature, contre 666 o pour la signature elle-meme (626 o de s2 compresse + 40 o de nonce, qui reste public).

### Bloc reel recalcule (seuil du cycle 2 : 7 041 signatures, 86 %)

| Poste | Cellules / signature | Statut | Temps pour 7 041 signatures, 8 vCPU |
|---|---|---|---|
| Arithmetique (equation + normes) | 57 856 | **mesure** | **139 s** (19,7 ms / signature) |
| SHAKE256 : HashToPoint (10 permutations) + empreinte de la cle (7) | ~1 071 000 | **estime** (Keccak-f a ~63 000 cellules, non reverifie) | 2 564 s a 0,34 us / cellule, 8 220 s a 1,09 us / cellule |
| **Total** | ~1,13 M | | **2 700 a 8 360 s, soit 4,5 a 13,9 intervalles de bloc** |

Lecture :
- **L'arithmetique de Falcon n'est pas le probleme** : 2 min 20 pour tout un bloc sur 8 vCPU. Le hachage SHAKE256 dans le circuit pese ~95 % du cout. L'etape suivante est donc soit une AIR Keccak-f mesuree, soit une architecture qui sort le hachage du circuit.
- Piste notee pour l'etape 2, **non evaluee** : si la sortie engage l'empreinte SHAKE de la cle (hvk, 64 o) au lieu d'une empreinte libre, le verifieur peut recalculer c lui-meme (mu ne depend que de hvk, du message et du nonce publics). Il ne resterait dans le circuit que l'empreinte de la cle (7 permutations, ~500 000 cellules par signature au lieu de 1,13 M), au prix de 64 o publics par entree.
- La fourchette 4,5 a 13,9 recoupe l'estimation du cycle 2 (13,9) a son haut : l'estimation n'etait pas fausse, mais le cout par cellule du hachage reste l'inconnue principale.

### Echecs et compromis consignes

1. **Paniques muettes** : un premier `set_hook` global rendait muettes toutes les paniques, y compris l'assertion du second chemin ; le programme s'arretait sans message. Corrige : silence limite a l'appel du prouveur sur les traces falsifiees (`VOIR_PANIQUES=1` pour les voir).
2. **Cle publique en domaine NTT** : fn-dsa 0.4 encode h dans le domaine NTT (`mqpoly_div_small_nttx`, sortie « NTT/external »). Decodee telle quelle, elle donnait 40 desaccords sur 40 avec la crate (s1 uniforme). Le second chemin l'a detecte ; corrige par `mqpoly_NTT_to_int`.
3. **Controle de degre en debogage** : winterfell exige en debogage que le degre reel de chaque contrainte egale le degre declare. Certaines colonnes de bits sont identiquement nulles (bits hauts de la marge et de U), donc de degre reel 0 : le controle echoue sur la trace honnete. C'est un controle d'egalite propre au mode debogage ; les degres declares restent des bornes superieures, et la validation ligne a ligne de la trace, faite avant, passe. Les mesures sont en `--release`.
4. **Premier cas d) mal isole** : la premiere version decalait s1 sans recalculer ses bits ni la marge ; elle etait rejetee par la borne de s1, pas par celle de U. L'ablation l'a montre (cas d) toujours rejete sans borne de U). Corrige (`tamper_s1u`), puis ablation rejouee : accepte sans la borne, rejete avec.
5. **Compromis** : SHAKE256 hors du circuit ; cle publique (pas cachee) ; bornes par decomposition en bits (un argument de recherche de type LogUp les diviserait sans doute par 3 a 5, non mesure) ; blowup 8 garde pour comparer au cycle 2 alors que le degre 2 permettrait 4 ; un lot de 7 041 signatures en une seule preuve demanderait 3,6 M lignes x 113 colonnes x 8 (LDE), soit ~26 Go : hors de portee de cette VM sans recursion ni decoupage en lots.

## Cycle 3, controle de securite du circuit (05/12/2026)

### 1. Le point alpha est tire apres l'engagement (Fiat-Shamir) : VERIFIE dans le code

Lu dans `winter-verifier-0.13.1/src/lib.rs` :
- ligne 100 et 101 : la graine du tirage est le contexte de la preuve **plus les entrees publiques** (`pub_inputs.to_elements()`, donc tous les coefficients de h et c) ;
- ligne 175 : le tirage est reensemence avec l'engagement (racine de Merkle) de la trace principale ;
- ligne 180 : alpha est tire **ensuite** (`get_aux_rand_elements`), dans l'extension quadratique (corps a ~2^128 elements).
Le prouveur fait la meme suite (`winter-prover-0.13.1/src/lib.rs`, engagement de la trace principale puis tirage), mais c'est le verifieur qui recalcule alpha lui-meme : un alpha choisi par le prouveur donnerait des assertions auxiliaires fausses et la preuve tomberait.
Un prouveur malveillant ne peut que **rejouer** des traces jusqu'a tomber sur un alpha favorable. Chaque essai reussit avec une probabilite <= 1023 / p^2, soit environ 2^-118 par signature et environ 2^-108 pour un lot de 256 (borne d'union). Ce terme est domine par la securite conjecturee du STARK (111 bits).

### 2. Relecture de l'argument « V sans borne » : SAIN (demontre, deux relectures concordantes)

Hypotheses : h_d et c_d entiers dans [0, q) (fournis par le verifieur), alpha tire comme ci-dessus.
1. Les decompositions donnent, sur Z : |s1_i| <= 840 et |s2_i| <= 840, car a + b = 1680 avec a, b < 2^11 et 2^12 < p. Elles donnent aussi -2^21 <= U_i < 2^21.
2. Le test en alpha force, sauf probabilite <= 1023 / p^2, l'egalite dans F_p[x] : S2*H + S1 - C - q*U - (x^512 + 1)*V = 0.
3. Pour les degres k de 512 a 1023, seuls S2*H et le terme x^512 * V interviennent, donc V_(k-512) = (S2*H)_k dans F_p. Or (S2*H)_k est une somme d'au plus 512 produits bornes par 840 x 12288, donc un entier de valeur absolue < 5,3e9 < p / 2. **V est donc entierement determine et deja petit** : il n'a aucun degre de liberte a exploiter. Le coefficient V_511 vaut 0, car deg(S2*H) <= 1022.
4. Pour k < 512 : (S2*H)_k + s1_k - c_k - q*U_k - V_k = 0 dans F_p, et chaque terme est borne en valeur absolue (5,3e9, 840, 12289, 2,6e10, 5,3e9), soit une somme < 4,2e10 < p / 2. L'egalite vaut donc sur Z.
5. D'ou l'egalite S2*H + S1 - C = q*U + (x^512 + 1)*V dans Z[x], c'est-a-dire S1 = C - S2*H dans Z_q[x] / (x^512 + 1). Comme |s1_i| <= 840 < q / 2, S1 est le representant centre : c'est exactement le s1 du verifieur de reference.
6. La norme cumulee est une somme d'entiers <= 2 x 512 x 840^2 < 7,3e8, et la marge tient sur 26 bits : l'egalite SQBETA = norme + marge vaut sur Z, donc norme <= SQBETA.

Relecture independante par un sous-agent Opus, a qui on a donne le code et non cette conclusion : **meme verdict** sur V, sur les bornes, sur la disposition des lignes (derniere ligne couverte par g, remises a zero, coefficient de degre 0 lie par l'assertion principale) et sur alpha.
**Relecture Fable 5 : non faite**, le quota Fable etait epuise ce jour-la (erreur 429). A refaire avant toute revendication publique.

### 3. Points releves par la relecture, et suite donnee

- **Faille operationnelle, corrigee** : l'interrupteur d'ablation `SANS_BORNE_U` etait une variable d'environnement lue **aussi par le verifieur**. Un verifieur lance avec cette variable aurait accepte une contrefacon totale (s2 = 0, s1 = 0, U = -c / q dans le corps). Il est desormais une option de compilation (`--features sans_borne_u`), absente par defaut. Le binaire normal ne peut plus l'activer.
- **Hypothese a documenter** : la solidite exige que h et c soient des entiers de [0, q) fournis par le verifieur (h decode de la cle, c recalcule par SHAKE a partir du nonce public). Des elements de corps arbitraires casseraient l'etape 4. **Si la cle devient cachee** (architectures B, C, D de l'etape 2), h devient un temoin et il faut ajouter la borne 0 <= h_i < q dans le circuit (2 x 14 bits par coefficient, comptee dans le modele).
- **Ecart d'enonce** : le circuit prouve l'existence d'un s2 court qui satisfait l'equation, et non l'existence d'une signature **encodable**. La crate exige en plus que le codage compresse tienne dans la taille fixe (`comp_decode`). Le langage prouve est donc un peu plus large que l'ensemble des signatures acceptees. Ce n'est pas exploitable sans resoudre SIS, puisque trouver un tel s2 court reste aussi dur que forger, mais il faut le dire.
- Robustesse : `Air::new` panique (au lieu de rejeter) si le nombre de paires (h, c) ne correspond pas a la longueur de la trace. C'est un deni de service pour le processus verifieur, pas une acceptation. Ce n'est pas corrige dans ce prototype.

### 4. Correction du cycle 2

« 3,3 entrees par transaction » etait la **moyenne des rapports par bloc**, tiree vers le haut par quelques blocs de consolidation. Le rapport des sommes vaut 8 151 / 3 022 = **2,7**. Les calculs du cycle 2 (seuil, poids) utilisaient les totaux d'entrees et ne changent pas. Seule la phrase etait fausse.

## Cycle 3, etape 2 : architectures de production de preuve (05/12/2026)

Outil : `tools/archi.py` (`python3 -I tools/archi.py 112.16 0.69 > data/archi.md`). Sortie complete : `data/archi.md`.

### Passage a l'echelle du prouveur (mesure, `SEUL_K=k RAYON_NUM_THREADS=t`)

| fils | K = 64 (ms / signature) | K = 256 (ms / signature) |
|---|---|---|
| 1 | 74,5 | 112,2 |
| 2 | 36,5 | 57,7 |
| 4 | 19,1 | 32,3 |
| 8 | 14,7 | 20,2 |

- Acceleration 5,5 sur 8 fils a K = 256 (efficacite 0,69).
- **Le cout par signature croit avec la taille du lot** (74 puis 112 ms.coeur de K = 64 a K = 256), plus vite que le facteur logarithmique de la FFT : effets de cache probables. Le modele prend 112 ms.coeur (K = 256). Un lot de 7 000 signatures n'a **pas** ete mesure et pourrait couter plus.

### Echantillon de 20 blocs sur 20 mois (avril 2025 a novembre 2026)

`data/blocs-mois/`, hauteurs 978856 - 4383 k (k = 1 a 20), liste et dates dans `index.txt`. Second chemin : nombre de transactions et poids des blocs 974473 et 904345 identiques a l'API mempool.space. 3 blocs ne sont pas pleins (0,65, 0,91 et 3,71 MWU) ; les modeles ne gardent que les 17 blocs pleins.
- 2,3 entrees par transaction (rapport des sommes), contre 2,7 sur les blocs consecutifs.
- Reutilisation des cles revelees, ponderee : meme transaction 21,1 % (18,1 % sur les consecutifs), **meme bloc 38,1 % (38,6 %)**. Le taux de 39 % tient donc dans le temps en moyenne ponderee, mais varie de 8 % a 98 % selon le bloc (mediane 26 %).
- Le taux de 50 % (fenetre de 20 blocs consecutifs) **n'est pas testable** sur des blocs espaces d'un mois. Non reverifie.
- Poids FN-DSA-512 median : 15,7 MWU sans dedup, 12,6 avec dedup meme bloc (consecutifs : 15,0 et 12,2). ML-DSA-44 : 33,4 MWU.

### Quatre architectures (FN-DSA-512)

Temoin restant par entree agregee : B 1 o ; C 107 o (nonce 40 o + empreinte hvk 64 o publics) ; D 140 o (nonce, hvk, engagement RPO de la cle 32 o) ; A cle revelee dedupliquee + nonce. Cellules : arithmetique mesuree (57 856) + borne de h cachee (EST, 14 336) + hachage (EST : Keccak-f a 63 000 cellules, 17 permutations pour B, 7 pour C ; RPO 5 000 pour D). Cout des cellules de hachage : x1 a x3,2 celui de l'arithmetique (rapport des deux AIR mesurees).

Reponse a la question « hachage hors circuit » : **sorti du circuit, le hachage ne permet PAS de cacher la cle de facon standard.** c = HashToPoint(nonce, mu) et mu depend de hvk = SHAKE256(cle). Le noeud peut recalculer c s'il connait hvk (64 o) et le nonce (40 o), sans connaitre la cle. Mais il faut alors prouver hvk = SHAKE256(cle cachee), donc remettre 7 permutations dans le circuit (architecture C). Les deux seules facons de garder tout SHAKE dehors sont : reveler la cle (A, ne tient presque jamais sous 4 MWU), ou lier la cle par un engagement algebrique (D) en faisant confiance a un hvk declare dans la sortie, ce qui **sort du FN-DSA standard** et demande une analyse cryptographique non faite.

### Lecture

- Prouveur centralise : B tient sous 4 MWU dans tous les blocs pleins, avec 37 a 120 coeurs pour une preuve en 10 min et 370 a 1 200 pour 60 s. C (standard) divise le cout par 2 et tient dans 14 a 19 blocs sur 17 a 20. D coute 3 coeurs mais ne tient que dans 7 a 12 blocs et n'est pas standard.
- Une seule preuve de 7 000 signatures avec Keccak demanderait de l'ordre de 8 milliards de cellules x 8 (LDE), soit plusieurs centaines de Go : sans recursion, le prouveur centralise devra lui aussi decouper en paquets.
- **Paquets de 16 ou 64 en mempool : toujours perdants.** La preuve (90 a 105 ko) pese plus que les temoins qu'elle retire, pour toutes les architectures. A 256, le gain devient positif mais les paquets disponibles ne suffisent jamais a passer sous 4 MWU. A 1 024 (taille de preuve EXTRAPOLEE), seule B passe, dans 7 blocs sur 17 a 20. Sans recursion (absente de winterfell), l'agregation en mempool est inferieure au prouveur centralise.
- Recursion, GPU : **non mesures**.

### Echecs et compromis de l'etape

- Relecture Fable du circuit impossible (quota epuise) ; remplacee provisoirement par une relecture Opus independante.
- Article LaBRADOR Falcon (Aardal, Aranha, Boudgoust, Kolby, Takahashi, CRYPTO 2024, ePrint 2024/311) : reference **confirmee** sur la page ePrint, mais le PDF a renvoye 403 et le telechargement direct a ete refuse. Aucun chiffre de l'article n'est repris. A completer avec le PDF.
