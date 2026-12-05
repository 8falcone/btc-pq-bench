
threads rayon: 8
second chemin: 400/400 verdicts identiques a fn-dsa (200 valides acceptes, 200 alteres rejetes)

| Cas | attendu | verdict | preuve ms | verif ms | octets | bits | detail |
|---|---|---|---|---|---|---|---|
| honnete, 1 signature | accepte | accepte | 49 | 1.8 | 64488 | 111 |  |
| message altere (c d'un autre message) | rejete | rejete | 32 | 2.2 | 65066 | 111 | verifieur: constraint evaluations over the out-of-domain frame are inconsistent |
| cle publique d'un autre signataire | rejete | rejete | 30 | 1.2 | 63521 | 111 | verifieur: constraint evaluations over the out-of-domain frame are inconsistent |
| signature forgee (s2 aleatoire, |s2| <= 100) | rejete | rejete | 33 | 1.6 | 64170 | 111 | verifieur: constraint evaluations over the out-of-domain frame are inconsistent |
| polynome falsifie : s1 + 1 (bits et marge recalcules), U + 1/q dans le corps | rejete | rejete | 41 | 1.8 | 64903 | 111 | verifieur: constraint evaluations over the out-of-domain frame are inconsistent |
| marge de norme falsifiee (bits a 1) | rejete | rejete | 33 | 1.8 | 63590 | 111 | verifieur: constraint evaluations over the out-of-domain frame are inconsistent |
| s2_0 = 841 (hors borne 840) | rejete | rejete | 34 | 1.4 | 64009 | 111 | verifieur: constraint evaluations over the out-of-domain frame are inconsistent |
| h public modifie d'une unite | rejete | rejete | 34 | 1.6 | 64491 | 111 | verifieur: constraint evaluations over the out-of-domain frame are inconsistent |

| K signatures | lignes | cellules principales | cellules aux (base) | preuve ms (8 fils) | us/cellule | verif ms | octets | bits | K-1 honnetes + 1 falsifiee |
|---|---|---|---|---|---|---|---|---|---|
| 1 | 512 | 50688 | 7168 | 28 | 0.489 | 1.3 | 63498 | 111 | rejete |
| 16 | 8192 | 811008 | 114688 | 275 | 0.297 | 3.6 | 90394 | 111 | rejete |
| 64 | 32768 | 3244032 | 458752 | 912 | 0.246 | 11.4 | 104764 | 111 | rejete |
| 256 | 131072 | 12976128 | 1835008 | 5041 | 0.340 | 36.5 | 120842 | 111 | rejete |
