"""Cycle 2, prototype 1 : deduplication des cles publiques sur de vrais blocs Bitcoin.
Lit des blocs bruts, classe les entrees, mesure la reutilisation des cles revelees
(P2WPKH et P2PKH, les seules qui revelent la cle dans le bloc), puis recalcule le poids
du bloc si chaque entree portait une signature PQ (cle + signature dans le temoin).
Usage : python3 -I tools/blocs.py data/blocs/*.bin"""
import sys, json, hashlib

def vi(b, o):
    x = b[o]
    if x < 0xfd: return x, o + 1
    n = {0xfd: 2, 0xfe: 4, 0xff: 8}[x]
    return int.from_bytes(b[o+1:o+1+n], 'little'), o + 1 + n

def vsz(n): return 1 if n < 0xfd else 3 if n <= 0xffff else 5

def pushes(s):
    out, o = [], 0
    while o < len(s):
        op = s[o]; o += 1
        if 1 <= op <= 75: out.append(s[o:o+op]); o += op
        elif op == 76: n = s[o]; out.append(s[o+1:o+1+n]); o += 1 + n
        elif op == 77: n = int.from_bytes(s[o:o+2], 'little'); out.append(s[o+2:o+2+n]); o += 2 + n
        else: out.append(None)
    return out

def is_pk(x): return x is not None and ((len(x) == 33 and x[0] in (2, 3)) or (len(x) == 65 and x[0] == 4))

def parse(b):
    o = 80; ntx, o = vi(b, o); txs = []
    for t in range(ntx):
        o0 = o; o += 4; seg = b[o] == 0 and b[o+1] != 0
        if seg: o += 2
        nin, o = vi(b, o); ins = []
        for _ in range(nin):
            prev = b[o:o+36]; o += 36; ln, o = vi(b, o); ss = b[o:o+ln]; o += ln + 4
            ins.append({'coinbase': prev[:32] == bytes(32), 'ss': ss, 'wit': []})
        nout, o = vi(b, o)
        for _ in range(nout):
            o += 8; ln, o = vi(b, o); o += ln
        wstart = o
        if seg:
            for i in ins:
                n, o = vi(b, o)
                for _ in range(n):
                    ln, o = vi(b, o); i['wit'].append(b[o:o+ln]); o += ln
        wit_bytes = (o - wstart + 2) if seg else 0
        o += 4
        txs.append({'ins': ins, 'nout': nout, 'size': o - o0, 'wit': wit_bytes})
    assert o == len(b), "analyse incomplete"
    return txs

def classify(i):
    w = i['wit']
    if w and w[-1][:1] == b'\x50' and len(w) >= 2: w = w[:-1]  # annexe
    if len(w) == 2 and is_pk(w[1]) and len(w[1]) == 33 and not i['ss']: return 'p2wpkh', w[1]
    if len(w) == 1 and len(w[0]) in (64, 65): return 'p2tr_cle', None
    if not w:
        p = pushes(i['ss'])
        if len(p) == 2 and is_pk(p[1]): return 'p2pkh', p[1]
        if len(p) == 1 and p[0] is not None and len(p[0]) == 22: return 'autre', None
        return 'autre', None
    if len(w) == 2 and is_pk(w[1]) and i['ss']: return 'p2sh_p2wpkh', w[1]
    if len(w) >= 2 and w[-1][:1] in (b'\xc0', b'\xc1') or (len(w) >= 2 and len(w[-1]) % 32 == 1 and w[-1][0] & 0xfe == 0xc0): return 'p2tr_script', None
    return 'p2wsh_autre', None

PQ = {'FN-DSA-512': (897, 666), 'ML-DSA-44': (1312, 2420)}
REF = 4  # octets d'une reference vers une cle deja publiee (index dans le bloc ou registre)

def main(files):
    seen_window = set(); rows = []
    for f in sorted(files):
        txs = parse(open(f, 'rb').read())
        cnt = {}; pk_in = []  # (tx, pk)
        base = 80 + vsz(len(txs)); n_in = 0; real_w = 80 * 4 + vsz(len(txs)) * 4
        for t, tx in enumerate(txs):
            real_w += (tx['size'] - tx['wit']) * 4 + tx['wit']
            for i in tx['ins']:
                if i['coinbase']: continue
                n_in += 1
                k, pk = classify(i); cnt[k] = cnt.get(k, 0) + 1
                if pk is not None: pk_in.append((t, pk))
            # hors temoin PQ : on retire scriptSig et temoin actuels
            base += tx['size'] - tx['wit'] - sum(len(i['ss']) + vsz(len(i['ss'])) - 1 for i in tx['ins'] if not i['coinbase'])
        n_tx = len(txs) - 1
        # reutilisation
        uniq_tx = len({(t, pk) for t, pk in pk_in}); uniq_blk = len({pk for _, pk in pk_in})
        in_window = sum(1 for pk in {pk for _, pk in pk_in} if pk in seen_window)
        r = {'bloc': f.split('/')[-1][:-4], 'tx': n_tx, 'entrees': n_in, 'poids_reel_MWU': real_w / 1e6,
             'types': cnt, 'cles_revelees': len(pk_in),
             'reuse_intra_tx': 1 - uniq_tx / max(1, len(pk_in)), 'reuse_intra_bloc': 1 - uniq_blk / max(1, len(pk_in)),
             'reuse_fenetre': 1 - (uniq_blk - in_window) / max(1, len(pk_in)), 'fenetre_blocs': len(rows)}
        seen_window |= {pk for _, pk in pk_in}
        # poids PQ selon la variante de deduplication
        for name, (pkl, sigl) in PQ.items():
            full = 1 + vsz(sigl) + sigl + vsz(pkl) + pkl
            refd = 1 + vsz(sigl) + sigl + 1 + REF
            seg_flag = 2 * n_tx
            def W(rate_measured, extrapolate):
                # rate s'applique aux entrees a cle revelee ; extrapolate : aussi aux autres
                k_rev = len(pk_in); k_oth = n_in - k_rev
                dedup = rate_measured * (k_rev + (k_oth if extrapolate else 0))
                wit = seg_flag + (n_in - dedup) * full + dedup * refd
                return (base * 4 + wit) / 1e6
            r[name] = {'sans_dedup': W(0, False)}
            for lab, rate in (('intra_tx', r['reuse_intra_tx']), ('intra_bloc', r['reuse_intra_bloc']), ('fenetre', r['reuse_fenetre'])):
                r[name][lab + '_strict'] = W(rate, False); r[name][lab + '_extrapole'] = W(rate, True)
        rows.append(r)
    print(json.dumps(rows, indent=0))

if __name__ == '__main__': main(sys.argv[1:])
