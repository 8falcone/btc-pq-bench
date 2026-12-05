Mesures injectees : 112.16 ms.coeur par signature arithmetique (1 fil), efficacite 8 fils 0.69, soit 1.94 us.coeur par cellule.

### 20 blocs consecutifs (978856-978875), registre 20 blocs : 20 blocs pleins

| Architecture | statut | blocs sous 4 MWU possibles | part prouvee (mediane) | preuve (ko) | s.coeur / bloc (mediane, bas-haut) | coeurs pour 10 min | coeurs pour 60 s |
|---|---|---|---|---|---|---|---|
| B : tout SHAKE dans le circuit, cle cachee | standard | 20 / 20 | 87 % | 159 | 15 200 - 46 528 | 37 - 112 | 367 - 1 124 |
| C : HashToPoint hors circuit, SHAKE(cle) dedans, hvk public | standard | 19 / 20 | 95 % | 160 | 7 447 - 21 525 | 18 - 52 | 180 - 520 |
| D : tout SHAKE hors circuit, cle cachee par engagement RPO | NON standard | 12 / 20 | 97 % | 160 | 1 154 | 3 | 28 |
| A : tout SHAKE hors circuit, cle revelee (dedup) | standard | 1 / 20 | 95 % | 157 | 678 | 2 | 16 |

Agregation par paquets en mempool (sans recursion : chaque paquet garde sa preuve dans le bloc)

| Architecture | K | gain net par paquet (o) | blocs sous 4 MWU | paquets (mediane) | part des entrees |
|---|---|---|---|---|---|
| B | 16 | -70 948 | 0 / 20 | - | - |
| B | 64 | -26 980 | 0 / 20 | - | - |
| B | 256 | 190 293 | 0 / 20 | - | - |
| B | 1024 | 1 107 698 | 7 / 20 | 7 | 96 % |
| C | 16 | -72 644 | 0 / 20 | - | - |
| C | 64 | -33 764 | 0 / 20 | - | - |
| C | 256 | 163 157 | 0 / 20 | - | - |
| C | 1024 | 999 154 | 2 / 20 | 6 | 96 % |
| D | 16 | -73 172 | 0 / 20 | - | - |
| D | 64 | -35 876 | 0 / 20 | - | - |
| D | 256 | 154 709 | 0 / 20 | - | - |
| D | 1024 | 965 362 | 0 / 20 | - | - |
| A | 16 | -80 330 | 0 / 20 | - | - |
| A | 64 | -64 508 | 0 / 20 | - | - |
| A | 256 | 40 182 | 0 / 20 | - | - |
| A | 1024 | 507 254 | 0 / 20 | - | - |

### 20 blocs consecutifs, dedup meme bloc : 20 blocs pleins

| Architecture | statut | blocs sous 4 MWU possibles | part prouvee (mediane) | preuve (ko) | s.coeur / bloc (mediane, bas-haut) | coeurs pour 10 min | coeurs pour 60 s |
|---|---|---|---|---|---|---|---|
| B : tout SHAKE dans le circuit, cle cachee | standard | 20 / 20 | 87 % | 159 | 15 292 - 46 809 | 37 - 113 | 369 - 1 131 |
| C : HashToPoint hors circuit, SHAKE(cle) dedans, hvk public | standard | 19 / 20 | 96 % | 160 | 7 469 - 21 588 | 18 - 52 | 180 - 521 |
| D : tout SHAKE hors circuit, cle cachee par engagement RPO | NON standard | 12 / 20 | 97 % | 160 | 1 155 | 3 | 28 |
| A : tout SHAKE hors circuit, cle revelee (dedup) | standard | 1 / 20 | 99 % | 158 | 707 | 2 | 17 |

Agregation par paquets en mempool (sans recursion : chaque paquet garde sa preuve dans le bloc)

| Architecture | K | gain net par paquet (o) | blocs sous 4 MWU | paquets (mediane) | part des entrees |
|---|---|---|---|---|---|
| B | 16 | -70 262 | 0 / 20 | - | - |
| B | 64 | -24 237 | 0 / 20 | - | - |
| B | 256 | 201 266 | 0 / 20 | - | - |
| B | 1024 | 1 151 590 | 7 / 20 | 7 | 96 % |
| C | 16 | -71 958 | 0 / 20 | - | - |
| C | 64 | -31 021 | 0 / 20 | - | - |
| C | 256 | 174 130 | 0 / 20 | - | - |
| C | 1024 | 1 043 046 | 2 / 20 | 6 | 96 % |
| D | 16 | -72 486 | 0 / 20 | - | - |
| D | 64 | -33 133 | 0 / 20 | - | - |
| D | 256 | 165 682 | 0 / 20 | - | - |
| D | 1024 | 1 009 254 | 0 / 20 | - | - |
| A | 16 | -80 330 | 0 / 20 | - | - |
| A | 64 | -64 508 | 0 / 20 | - | - |
| A | 256 | 40 182 | 0 / 20 | - | - |
| A | 1024 | 507 254 | 0 / 20 | - | - |

### 20 blocs mensuels (avril 2025 - novembre 2026), dedup meme bloc : 17 blocs pleins

| Architecture | statut | blocs sous 4 MWU possibles | part prouvee (mediane) | preuve (ko) | s.coeur / bloc (mediane, bas-haut) | coeurs pour 10 min | coeurs pour 60 s |
|---|---|---|---|---|---|---|---|
| B : tout SHAKE dans le circuit, cle cachee | standard | 17 / 17 | 89 % | 160 | 16 265 - 49 787 | 39 - 120 | 393 - 1 203 |
| C : HashToPoint hors circuit, SHAKE(cle) dedans, hvk public | standard | 14 / 17 | 97 % | 160 | 7 780 - 22 488 | 19 - 54 | 188 - 543 |
| D : tout SHAKE hors circuit, cle cachee par engagement RPO | NON standard | 7 / 17 | 99 % | 159 | 1 075 | 3 | 26 |
| A : tout SHAKE hors circuit, cle revelee (dedup) | standard | 2 / 17 | 95 % | 162 | 989 | 2 | 24 |

Agregation par paquets en mempool (sans recursion : chaque paquet garde sa preuve dans le bloc)

| Architecture | K | gain net par paquet (o) | blocs sous 4 MWU | paquets (mediane) | part des entrees |
|---|---|---|---|---|---|
| B | 16 | -69 159 | 0 / 17 | - | - |
| B | 64 | -19 824 | 0 / 17 | - | - |
| B | 256 | 218 917 | 0 / 17 | - | - |
| B | 1024 | 1 222 195 | 7 / 17 | 7 | 99 % |
| C | 16 | -70 855 | 0 / 17 | - | - |
| C | 64 | -26 608 | 0 / 17 | - | - |
| C | 256 | 191 781 | 0 / 17 | - | - |
| C | 1024 | 1 113 651 | 0 / 17 | - | - |
| D | 16 | -71 383 | 0 / 17 | - | - |
| D | 64 | -28 720 | 0 / 17 | - | - |
| D | 256 | 183 333 | 0 / 17 | - | - |
| D | 1024 | 1 079 859 | 0 / 17 | - | - |
| A | 16 | -80 330 | 0 / 17 | - | - |
| A | 64 | -64 508 | 0 / 17 | - | - |
| A | 256 | 40 182 | 0 / 17 | - | - |
| A | 1024 | 507 254 | 0 / 17 | - | - |

