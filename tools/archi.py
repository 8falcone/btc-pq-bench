"""Cycle 3, etape 2 : modele des architectures d'agregation pour FN-DSA-512, bloc par bloc.
Entrees : sorties de tools/blocs.py (data/blocs.json, data/blocs-mois.json) et mesures du
circuit (data/cycle3_air.md, mesure 1 fil). Tout ce qui n'est pas mesure est marque EST.
Usage : python3 -I tools/archi.py T1_MS_PAR_SIG EFF8
  T1_MS_PAR_SIG : temps 1 fil mesure par signature du circuit arithmetique (ms)
  EFF8          : efficacite parallele mesuree sur 8 fils (acceleration / 8)"""
import sys, json, math, statistics as st

T1, EFF = float(sys.argv[1]), float(sys.argv[2])
FULL = 1 + 3 + 666 + 3 + 897          # temoin d'une entree FN-DSA-512 sans dedup (o)
SIGPUSH = 1 + 3 + 666                 # part signature de ce temoin
LIMIT = 4_000_000
ARITH = 57_856                        # cellules mesurees par signature (equation + normes)
HRANGE = 512 * 28                     # EST : borne 0 <= h < q si la cle est cachee (2 x 14 bits)
KECCAK = 63_000                       # EST : cellules par permutation Keccak-f (non reverifie)
RPO = 5_000                           # EST : engagement algebrique RPO de h (16 permutations)
C_ARITH = T1 / 1e3 / ARITH            # s.coeur par cellule, mesure (1 fil)
HASH_FACTOR = (1.0, 3.2)              # cout par cellule des AIR de hachage : x1 a x3,2 (cycle 2 : 1,09 contre 0,34 us)

# P(K) mesure : 63 498 (1), 90 394 (16), 104 764 (64), 120 842 (256) ; au-dela, +8 ko par doublement (EXTRAPOLE)
PMES = {1: 63498, 16: 90394, 64: 104764, 256: 120842}
def proof_size(k):
    if k in PMES: return PMES[k]
    if k <= 256:
        ks = sorted(PMES); lo = max(x for x in ks if x <= k); hi = min(x for x in ks if x >= k)
        return PMES[lo] + (PMES[hi] - PMES[lo]) * math.log2(k / lo) / math.log2(hi / lo) if hi > lo else PMES[lo]
    return 120842 + 8000 * math.log2(k / 256)

# architectures : (nom, temoin restant par entree agregee (o) ou None = cle revelee, cellules arith, cellules hachage, statut)
ARCHS = [
    ("B : tout SHAKE dans le circuit, cle cachee", 1, ARITH + HRANGE, 17 * KECCAK, "standard"),
    ("C : HashToPoint hors circuit, SHAKE(cle) dedans, hvk public", 1 + 41 + 65, ARITH + HRANGE, 7 * KECCAK, "standard"),
    ("D : tout SHAKE hors circuit, cle cachee par engagement RPO", 1 + 41 + 65 + 33, ARITH + HRANGE + RPO, 0, "NON standard"),
    ("A : tout SHAKE hors circuit, cle revelee (dedup)", None, ARITH, 0, "standard"),
]

def block_model(r, dedup):
    n_in, n_tx = r['entrees'], r['tx']
    base4 = r['FN-DSA-512']['sans_dedup'] * 1e6 - 2 * n_tx - n_in * FULL
    w0 = r['FN-DSA-512'][dedup] * 1e6
    w_avg = (w0 - base4 - 2 * n_tx) / n_in
    return n_in, w0, w_avg

def central(r, dedup, arch):
    name, w_agg, ca, ch, _ = arch
    n_in, w0, w_avg = block_model(r, dedup)
    if w_agg is None: w_agg = w_avg - SIGPUSH + 41
    gain = w_avg - w_agg
    k = n_in
    for _ in range(5):
        f = (w0 - LIMIT + proof_size(max(k, 1))) / (n_in * gain)
        k = max(1, math.ceil(min(f, 1) * n_in))
    if f > 1:
        return dict(ok=False, wmin=(w0 - n_in * gain + proof_size(n_in)) / 1e6)
    cs = [k * (ca + ch * hf) * C_ARITH for hf in HASH_FACTOR]  # s.coeur
    return dict(ok=True, f=f, k=k, P=proof_size(k), cs=cs)

def packets(r, dedup, arch, K):
    name, w_agg, ca, ch, _ = arch
    n_in, w0, w_avg = block_model(r, dedup)
    if w_agg is None: w_agg = w_avg - SIGPUSH + 41
    save = K * (w_avg - w_agg) - proof_size(K)
    if save <= 0: return dict(ok=False, save=save)
    npk = math.ceil(max(0, w0 - LIMIT) / save)
    if npk * K > n_in: return dict(ok=False, save=save, npk=npk)
    return dict(ok=True, save=save, npk=npk, frac=npk * K / n_in)

def fmt(x): return f"{x:,.0f}".replace(",", " ")

def main():
    print(f"Mesures injectees : {T1} ms.coeur par signature arithmetique (1 fil), efficacite 8 fils {EFF:.2f}, soit {C_ARITH*1e6:.2f} us.coeur par cellule.\n")
    for label, f, dedup in (("20 blocs consecutifs (978856-978875), registre 20 blocs", "data/blocs.json", "fenetre_extrapole"),
                            ("20 blocs consecutifs, dedup meme bloc", "data/blocs.json", "intra_bloc_extrapole"),
                            ("20 blocs mensuels (avril 2025 - novembre 2026), dedup meme bloc", "data/blocs-mois.json", "intra_bloc_extrapole")):
        rows = [r for r in json.load(open(f)) if r['poids_reel_MWU'] > 3.9]
        print(f"### {label} : {len(rows)} blocs pleins\n")
        print("| Architecture | statut | blocs sous 4 MWU possibles | part prouvee (mediane) | preuve (ko) | s.coeur / bloc (mediane, bas-haut) | coeurs pour 10 min | coeurs pour 60 s |\n|---|---|---|---|---|---|---|---|")
        for a in ARCHS:
            res = [central(r, dedup, a) for r in rows]
            ok = [x for x in res if x['ok']]
            if not ok:
                print(f"| {a[0]} | {a[4]} | 0 / {len(rows)} | - | - | - | poids mini {st.median(x['wmin'] for x in res):.2f} MWU | - |"); continue
            lo = st.median(x['cs'][0] for x in ok); hi = st.median(x['cs'][1] for x in ok)
            c10 = (lo / 600 / EFF, hi / 600 / EFF); c60 = (lo / 60 / EFF, hi / 60 / EFF)
            rng = lambda t: fmt(t[0]) if abs(t[0] - t[1]) < 0.5 else f"{fmt(t[0])} - {fmt(t[1])}"
            print(f"| {a[0]} | {a[4]} | {len(ok)} / {len(rows)} | {100*st.median(x['f'] for x in ok):.0f} % | {st.median(x['P'] for x in ok)/1e3:.0f} | {rng((lo, hi))} | {rng(c10)} | {rng(c60)} |")
        print("\nAgregation par paquets en mempool (sans recursion : chaque paquet garde sa preuve dans le bloc)\n")
        print("| Architecture | K | gain net par paquet (o) | blocs sous 4 MWU | paquets (mediane) | part des entrees |\n|---|---|---|---|---|---|")
        for a in ARCHS:
            for K in (16, 64, 256, 1024):
                res = [packets(r, dedup, a, K) for r in rows]
                ok = [x for x in res if x['ok']]
                g = st.median(x['save'] for x in res)
                extra = f"{st.median(x['npk'] for x in ok):.0f} | {100*st.median(x['frac'] for x in ok):.0f} %" if ok else "- | -"
                print(f"| {a[0][:1]} | {K} | {fmt(g)} | {len(ok)} / {len(rows)} | {extra} |")
        print()

if __name__ == '__main__': main()
