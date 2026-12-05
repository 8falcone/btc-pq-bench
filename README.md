# btc-pq-bench

Signatures post-quantiques dans Bitcoin : mesures de vérification, poids des vrais blocs et coût réel de l'agrégation par preuve STARK.

**Le rapport complet est dans [`REPORT.md`](REPORT.md).** Le journal chronologique, avec chaque échec et compromis, est dans [`RESEARCH_LOG.md`](RESEARCH_LOG.md).

En bref :
- FN-DSA-512 vérifie plus vite que Schnorr, mais un vrai bloc converti pèse 15 MWU pour une limite de 4.
- Un circuit STARK réel (winterfell) vérifie le cœur arithmétique de FN-DSA-512 pour 57 856 cellules et 112 ms·cœur par signature.
- Le hachage SHAKE256 dans le circuit domine le coût. Les paquets de 16 ou 64 signatures alourdissent le bloc.

Prototype d'ingénierie. Les chiffres sont étiquetés mesuré, démontré ou estimé dans le rapport.

## Compiler

Rust stable, édition 2024. Les commandes de reproduction sont à la fin de `REPORT.md`.

```
cargo run --release --bin falcon_air
```

La machine de mesure n'avait pas de compilateur C : elle utilisait `zig cc` comme éditeur de liens et comme `CC` (pour les bindings `libsecp256k1`), déclaré dans un `.cargo/config.toml` local, non versionné. Sur une machine ordinaire avec `cc`, rien n'est à configurer. Les mesures ont été faites avec `-C target-cpu=native`.

Les blocs bruts ne sont pas versionnés. Leurs hauteurs sont listées dans `data/blocs-mois/index.txt` (blocs mensuels) et dans `RESEARCH_LOG.md` (blocs 978856 à 978875). On les retélécharge par l'API de mempool.space (`/api/block-height/<h>`, puis `/api/block/<hash>/raw`).
