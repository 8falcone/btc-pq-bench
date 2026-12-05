//! Cycle 3, etape 1 : AIR winterfell reelle pour le coeur de la verification FN-DSA-512.
//!
//! Enonce prouve, pour chaque signature k (h_k et c_k publics, s2_k cache) :
//!   il existe s2, s1, U, V entiers tels que
//!     s2*h + s1 - c = q*U + (x^512 + 1)*V        (equation polynomiale sur Z)
//!     |s1_i| <= 840, |s2_i| <= 840                (borne L-infini de fn-dsa 0.4)
//!     ||s1||^2 + ||s2||^2 <= 34 034 726          (SQBETA[9])
//! Ce qui equivaut a la verification de la crate, hachage SHAKE256 (c = HashToPoint) mis a part :
//! c est recalcule hors du circuit par le verifieur a partir du nonce public.
//!
//! L'egalite polynomiale est testee en un point alpha de l'extension quadratique, tire apres
//! l'engagement de la trace principale (Schwartz-Zippel). Les bornes de s1, s2, U rendent
//! l'egalite vraie sur Z et pas seulement modulo p (voir RESEARCH_LOG.md, cycle 3).
//!
//! Disposition : 512 lignes par signature, la ligne i porte le coefficient de degre 511 - i.

use fn_dsa::*;
use fn_dsa_comm::{codec, mq, compute_mu, hash_to_point, hashed_vrfykey_from_vrfykey};
use rayon::prelude::*;
use std::time::Instant;
use winterfell::{
    crypto::{hashers::Blake3_256, DefaultRandomCoin, MerkleTree},
    math::{fields::f64::BaseElement, ExtensionOf, FieldElement, StarkField, ToElements},
    matrix::ColMatrix,
    Air, AirContext, Assertion, AuxRandElements, BatchingMethod, CompositionPoly,
    CompositionPolyTrace, DefaultConstraintCommitment, DefaultConstraintEvaluator,
    DefaultTraceLde, EvaluationFrame, FieldExtension, PartitionOptions, ProofOptions, Prover,
    StarkDomain, Trace, TraceInfo, TracePolyTable, TransitionConstraintDegree,
};

type B = BaseElement;
type H = Blake3_256<B>;

const Q: i64 = 12289;
const NN: usize = 512;
const BINF: i64 = 840;
const SQB: i64 = 34_034_726; // fn_dsa_comm::mq::SQBETA[9]

// colonnes principales
const CH: usize = 0;
const CS2: usize = 1;
const CC: usize = 2;
const CS1: usize = 3;
const CU: usize = 4;
const CV: usize = 5;
const CN: usize = 6;
const S1LO: usize = 7; // 11 bits de s1 + 840
const S1HI: usize = 18; // 11 bits de 840 - s1
const S2LO: usize = 29;
const S2HI: usize = 40;
const UB: usize = 51; // 22 bits de U + 2^21
const TB: usize = 73; // 26 bits de SQB - norme, ligne 511 de chaque bloc
const W: usize = 99;
const NB: usize = W - S1LO; // 92 colonnes de bits
const UOFF: i64 = 1 << 21;
const AUX_W: usize = 7; // Horner de h, s2, c, s1, U, V, puis puissance de alpha
const HCOLS: [usize; 6] = [CH, CS2, CC, CS1, CU, CV];

const N_MAIN: usize = 1 + 5 + NB + 1 + 5 + NB;

fn fe(x: i64) -> B {
    if x >= 0 { B::new(x as u64) } else { B::ZERO - B::new((-x) as u64) }
}

// ---------------------------------------------------------------- donnees FN-DSA reelles

#[derive(Clone)]
struct Inst { h: Vec<i64>, c: Vec<i64>, s2: Vec<i64> } // indice = degre
#[derive(Clone)]
struct Wit { s1: Vec<i64>, u: Vec<i64>, v: Vec<i64> }

struct Sample { vk: Vec<u8>, sig: Vec<u8>, msg: [u8; 32] }

fn sample(seed: u64) -> Sample {
    let logn = FN_DSA_LOGN_512;
    let mut kg = KeyPairGeneratorStandard::default();
    let mut s = vec![0u8; sign_key_size(logn)];
    let mut v = vec![0u8; vrfy_key_size(logn)];
    kg.keygen(logn, &mut rand_core06::OsRng, &mut s, &mut v);
    let mut sk = SigningKeyStandard::decode(&s).unwrap();
    let mut msg = [0u8; 32];
    msg[..8].copy_from_slice(&seed.to_le_bytes());
    let mut sig = vec![0u8; signature_size(logn)];
    sk.sign(&mut rand_core06::OsRng, &DOMAIN_NONE, &HASH_ID_RAW, &msg, &mut sig);
    Sample { vk: v, sig, msg }
}

fn ref_verify(vk: &[u8], sig: &[u8], msg: &[u8]) -> bool {
    VerifyingKeyStandard::decode(vk).map_or(false, |k| k.verify(sig, &DOMAIN_NONE, &HASH_ID_RAW, msg))
}

/// Decodage avec les fonctions publiques de fn-dsa-comm (memes appels que verify_inner).
fn instance(vk: &[u8], sig: &[u8], msg: &[u8]) -> Inst {
    let mut h16 = vec![0u16; NN];
    codec::modq_decode(&vk[1..], &mut h16).expect("cle");
    // fn-dsa 0.4 encode h dans le domaine NTT (mqpoly_div_small_nttx) : retour aux coefficients
    mq::mqpoly_ext_to_int(9, &mut h16);
    mq::mqpoly_NTT_to_int(9, &mut h16);
    mq::mqpoly_int_to_ext(9, &mut h16);
    let mut s2 = vec![0i16; NN];
    assert!(codec::comp_decode(&sig[41..], &mut s2), "signature");
    let mu = compute_mu(&hashed_vrfykey_from_vrfykey(vk), &DOMAIN_NONE, &HASH_ID_RAW, msg);
    let mut c16 = vec![0u16; NN];
    hash_to_point(&sig[1..41], &mu, &mut c16);
    Inst {
        h: h16.iter().map(|&x| x as i64 % Q).collect(),
        c: c16.iter().map(|&x| x as i64 % Q).collect(),
        s2: s2.iter().map(|&x| x as i64).collect(),
    }
}

/// Temoin calcule en entiers (produit d'ecole negacyclique), second chemin independant de la NTT de la crate.
fn witness(i: &Inst) -> Wit {
    let mut p = vec![0i64; 2 * NN];
    for a in 0..NN {
        if i.s2[a] == 0 { continue; }
        for b in 0..NN { p[a + b] += i.s2[a] * i.h[b]; }
    }
    let v: Vec<i64> = (0..NN).map(|j| p[j + NN]).collect();
    let w: Vec<i64> = (0..NN).map(|k| p[k] - p[k + NN]).collect();
    let s1: Vec<i64> = (0..NN).map(|k| {
        let r = (i.c[k] - w[k]).rem_euclid(Q);
        if r > Q / 2 { r - Q } else { r }
    }).collect();
    let u: Vec<i64> = (0..NN).map(|k| {
        let t = w[k] + s1[k] - i.c[k];
        assert_eq!(t % Q, 0);
        t / Q
    }).collect();
    Wit { s1, u, v }
}

fn native_ok(i: &Inst, w: &Wit) -> bool {
    let binf = i.s2.iter().chain(&w.s1).all(|x| x.abs() <= BINF);
    let n: i64 = i.s2.iter().chain(&w.s1).map(|x| x * x).sum();
    binf && n <= SQB
}

// ---------------------------------------------------------------- trace

struct FTrace { info: TraceInfo, main: ColMatrix<B> }
impl Trace for FTrace {
    type BaseField = B;
    fn info(&self) -> &TraceInfo { &self.info }
    fn main_segment(&self) -> &ColMatrix<B> { &self.main }
    fn read_main_frame(&self, i: usize, f: &mut EvaluationFrame<B>) {
        let n = (i + 1) % self.info.length();
        self.main.read_row_into(i, f.current_mut());
        self.main.read_row_into(n, f.next_mut());
    }
}

fn put_bits(cols: &mut [Vec<B>], start: usize, nb: usize, row: usize, val: i64) {
    let u = val as u64; // une valeur hors plage donne des bits faux : la trace est alors invalide
    for j in 0..nb { cols[start + j][row] = B::new((u >> j) & 1); }
}

fn to_i(x: B) -> i64 {
    let v = x.as_int();
    if v > B::MODULUS / 2 { -((B::MODULUS - v) as i64) } else { v as i64 }
}

/// Falsification du polynome pour la signature k : s1 + 1 au degre 0, bits de s1 et marge de norme
/// recalcules honnetement, U corrige de +1/q DANS LE CORPS. L'egalite polynomiale tient alors
/// modulo p ; seule la decomposition en bits de U est violee.
fn tamper_s1u(cols: &mut [Vec<B>], k: usize) {
    let r = k * NN + NN - 1;
    let s1 = to_i(cols[CS1][r]) + 1;
    assert!(s1.abs() <= BINF);
    cols[CS1][r] = fe(s1);
    put_bits(cols, S1LO, 11, r, s1 + BINF);
    put_bits(cols, S1HI, 11, r, BINF - s1);
    let s2 = to_i(cols[CS2][r]);
    let total = to_i(cols[CN][r]) + s1 * s1 + s2 * s2;
    assert!(total <= SQB);
    put_bits(cols, TB, 26, r, SQB - total);
    cols[CU][r] += B::new(Q as u64).inv();
}

/// Construit la trace ; `tamper` modifie une trace honnete pour les controles negatifs.
fn build_trace(items: &[(Inst, Wit)], tamper: Option<&dyn Fn(&mut [Vec<B>])>) -> FTrace {
    let n = NN * items.len();
    let mut cols = vec![vec![B::ZERO; n]; W];
    for (k, (ins, wit)) in items.iter().enumerate() {
        let mut norm = 0i64;
        for li in 0..NN {
            let r = k * NN + li;
            let d = NN - 1 - li;
            let (s1, s2) = (wit.s1[d], ins.s2[d]);
            cols[CH][r] = fe(ins.h[d]);
            cols[CS2][r] = fe(s2);
            cols[CC][r] = fe(ins.c[d]);
            cols[CS1][r] = fe(s1);
            cols[CU][r] = fe(wit.u[d]);
            cols[CV][r] = fe(wit.v[d]);
            cols[CN][r] = fe(norm);
            put_bits(&mut cols, S1LO, 11, r, s1 + BINF);
            put_bits(&mut cols, S1HI, 11, r, BINF - s1);
            put_bits(&mut cols, S2LO, 11, r, s2 + BINF);
            put_bits(&mut cols, S2HI, 11, r, BINF - s2);
            put_bits(&mut cols, UB, 22, r, wit.u[d] + UOFF);
            norm += s1 * s1 + s2 * s2;
            if li == NN - 1 { put_bits(&mut cols, TB, 26, r, SQB - norm); }
        }
    }
    if let Some(t) = tamper { t(&mut cols); }
    FTrace { info: TraceInfo::new_multi_segment(W, AUX_W, 1, n, vec![]), main: ColMatrix::new(cols) }
}

// ---------------------------------------------------------------- AIR

/// Ablation (controle de la loi 1) : `cargo run --release --features sans_borne_u --bin falcon_air`
/// retire la decomposition de U. Option de COMPILATION et non variable d'environnement : un verifieur
/// lance avec une variable d'environnement aurait accepte une contrefacon totale (releve par la relecture).
const fn no_urange() -> bool { cfg!(feature = "sans_borne_u") }

#[derive(Clone)]
struct Pub { h: Vec<Vec<B>>, c: Vec<Vec<B>> } // par signature, indice = degre
impl ToElements<B> for Pub {
    fn to_elements(&self) -> Vec<B> {
        self.h.iter().zip(&self.c).flat_map(|(a, b)| a.iter().chain(b).copied()).collect()
    }
}
fn pub_of(items: &[Inst]) -> Pub {
    Pub {
        h: items.iter().map(|i| i.h.iter().map(|&x| fe(x)).collect()).collect(),
        c: items.iter().map(|i| i.c.iter().map(|&x| fe(x)).collect()).collect(),
    }
}

struct FalconAir { ctx: AirContext<B>, p: Pub, n: usize }

fn bits<E: FieldElement<BaseField = B>>(row: &[E], start: usize, nb: usize) -> E {
    let mut s = E::ZERO;
    for j in (0..nb).rev() { s = s.double() + row[start + j]; }
    s
}
fn decomps<E: FieldElement<BaseField = B>>(row: &[E], out: &mut [E]) {
    let b = E::from(BINF as u32);
    out[0] = row[CS1] + b - bits(row, S1LO, 11);
    out[1] = b - row[CS1] - bits(row, S1HI, 11);
    out[2] = row[CS2] + b - bits(row, S2LO, 11);
    out[3] = b - row[CS2] - bits(row, S2HI, 11);
    out[4] = row[CU] + E::from(UOFF as u32) - bits(row, UB, 22);
}
impl Air for FalconAir {
    type BaseField = B;
    type PublicInputs = Pub;
    fn new(ti: TraceInfo, p: Pub, o: ProofOptions) -> Self {
        let n = ti.length();
        let k = n / NN;
        assert_eq!(p.h.len(), k);
        let c512 = vec![NN];
        let cn = vec![n];
        let mut d = vec![TransitionConstraintDegree::with_cycles(2, c512.clone())];
        d.extend((0..5).map(|_| TransitionConstraintDegree::new(1)));
        d.extend((0..NB).map(|_| TransitionConstraintDegree::new(2)));
        d.push(TransitionConstraintDegree::with_cycles(2, c512.clone()));
        d.extend((0..5).map(|_| TransitionConstraintDegree::with_cycles(1, cn.clone())));
        d.extend((0..NB).map(|_| TransitionConstraintDegree::with_cycles(2, cn.clone())));
        assert_eq!(d.len(), N_MAIN);
        let mut da: Vec<_> = (0..7).map(|_| TransitionConstraintDegree::with_cycles(1, c512.clone())).collect();
        da.push(TransitionConstraintDegree::with_cycles(2, c512.clone()));
        let ctx = AirContext::new_multi_segment(ti, d, da, 1 + 2 * k, AUX_W + 2 * k, o);
        FalconAir { ctx, p, n }
    }
    fn context(&self) -> &AirContext<B> { &self.ctx }

    fn get_periodic_column_values(&self) -> Vec<Vec<B>> {
        let m: Vec<B> = (0..NN).map(|i| if i < NN - 1 { B::ONE } else { B::ZERO }).collect();
        let e: Vec<B> = (0..NN).map(|i| if i == NN - 2 { B::ONE } else { B::ZERO }).collect();
        let g: Vec<B> = (0..self.n).map(|i| if i == self.n - 2 { B::ONE } else { B::ZERO }).collect();
        vec![m, e, g]
    }

    fn evaluate_transition<E: FieldElement<BaseField = B>>(&self, f: &EvaluationFrame<E>, pv: &[E], r: &mut [E]) {
        let (c, x) = (f.current(), f.next());
        let (m, e, g) = (pv[0], pv[1], pv[2]);
        r[0] = x[CN] - m * (c[CN] + c[CS1].square() + c[CS2].square());
        decomps(c, &mut r[1..6]);
        if no_urange() { r[5] = E::ZERO; }
        for j in 0..NB { let b = c[S1LO + j]; r[6 + j] = b * (b - E::ONE); }
        let o = 6 + NB;
        r[o] = e * (E::from(SQB as u32) - x[CN] - x[CS1].square() - x[CS2].square() - bits(x, TB, 26));
        let mut t = [E::ZERO; 5];
        decomps(x, &mut t);
        if no_urange() { t[4] = E::ZERO; }
        for j in 0..5 { r[o + 1 + j] = g * t[j]; }
        for j in 0..NB { let b = x[S1LO + j]; r[o + 6 + j] = g * b * (b - E::ONE); }
    }

    fn evaluate_aux_transition<F, E>(&self, mf: &EvaluationFrame<F>, af: &EvaluationFrame<E>, pv: &[F], ar: &AuxRandElements<E>, r: &mut [E])
    where F: FieldElement<BaseField = B>, E: FieldElement<BaseField = B> + ExtensionOf<F> {
        let a = ar.rand_elements()[0];
        let (m, e): (E, E) = (E::from(pv[0]), E::from(pv[1]));
        let (mc, mn, ac, an) = (mf.current(), mf.next(), af.current(), af.next());
        for j in 0..6 { r[j] = an[j] - m * (ac[j] * a + E::from(mc[HCOLS[j]])); }
        r[6] = an[6] - (m * ac[6] * a + (E::ONE - m));
        let ev = |j: usize| an[j] * a + E::from(mn[HCOLS[j]]);
        r[7] = e * (ev(1) * ev(0) + ev(3) - ev(2) - E::from(Q as u32) * ev(4) - (an[6] * a + E::ONE) * ev(5));
    }

    fn get_assertions(&self) -> Vec<Assertion<B>> {
        let mut v = vec![Assertion::single(CN, 0, B::ZERO)];
        for k in 0..self.p.h.len() {
            v.push(Assertion::single(CH, k * NN + NN - 1, self.p.h[k][0]));
            v.push(Assertion::single(CC, k * NN + NN - 1, self.p.c[k][0]));
        }
        v
    }

    fn get_aux_assertions<E: FieldElement<BaseField = B>>(&self, ar: &AuxRandElements<E>) -> Vec<Assertion<E>> {
        let a = ar.rand_elements()[0];
        let mut v: Vec<_> = (0..6).map(|j| Assertion::single(j, 0, E::ZERO)).collect();
        v.push(Assertion::single(6, 0, E::ONE));
        for k in 0..self.p.h.len() {
            let ph = horner(&self.p.h[k], a);
            let pc = horner(&self.p.c[k], a);
            v.push(Assertion::single(0, k * NN + NN - 1, ph));
            v.push(Assertion::single(2, k * NN + NN - 1, pc));
        }
        v
    }
}

fn horner<E: FieldElement<BaseField = B>>(a: &[B], alpha: E) -> E {
    let mut acc = E::ZERO;
    for d in (1..NN).rev() { acc = acc * alpha + E::from(a[d]); }
    acc
}

// ---------------------------------------------------------------- prouveur

struct FProver { o: ProofOptions, p: Pub }
impl Prover for FProver {
    type BaseField = B;
    type Air = FalconAir;
    type Trace = FTrace;
    type HashFn = H;
    type VC = MerkleTree<H>;
    type RandomCoin = DefaultRandomCoin<H>;
    type TraceLde<E: FieldElement<BaseField = B>> = DefaultTraceLde<E, H, Self::VC>;
    type ConstraintCommitment<E: FieldElement<BaseField = B>> = DefaultConstraintCommitment<E, H, Self::VC>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = B>> = DefaultConstraintEvaluator<'a, FalconAir, E>;
    fn get_pub_inputs(&self, _t: &FTrace) -> Pub { self.p.clone() }
    fn options(&self) -> &ProofOptions { &self.o }
    fn new_trace_lde<E: FieldElement<BaseField = B>>(&self, ti: &TraceInfo, m: &ColMatrix<B>, d: &StarkDomain<B>, po: PartitionOptions) -> (Self::TraceLde<E>, TracePolyTable<E>) {
        DefaultTraceLde::new(ti, m, d, po)
    }
    fn build_constraint_commitment<E: FieldElement<BaseField = B>>(&self, c: CompositionPolyTrace<E>, n: usize, d: &StarkDomain<B>, po: PartitionOptions) -> (Self::ConstraintCommitment<E>, CompositionPoly<E>) {
        DefaultConstraintCommitment::new(c, n, d, po)
    }
    fn new_evaluator<'a, E: FieldElement<BaseField = B>>(&self, air: &'a FalconAir, aux: Option<AuxRandElements<E>>, c: winterfell::ConstraintCompositionCoefficients<E>) -> Self::ConstraintEvaluator<'a, E> {
        DefaultConstraintEvaluator::new(air, aux, c)
    }
    fn build_aux_trace<E: FieldElement<BaseField = B>>(&self, t: &FTrace, ar: &AuxRandElements<E>) -> ColMatrix<E> {
        let a = ar.rand_elements()[0];
        let n = t.info.length();
        let mut cols = vec![vec![E::ZERO; n]; AUX_W];
        cols[6][0] = E::ONE;
        for i in 0..n - 1 {
            let m = i % NN < NN - 1;
            for j in 0..6 {
                cols[j][i + 1] = if m { cols[j][i] * a + E::from(t.main.get(HCOLS[j], i)) } else { E::ZERO };
            }
            cols[6][i + 1] = if m { cols[6][i] * a } else { E::ONE };
        }
        ColMatrix::new(cols)
    }
}

// ---------------------------------------------------------------- mesures et controles

fn opts() -> ProofOptions {
    ProofOptions::new(32, 8, 16, FieldExtension::Quadratic, 8, 31, BatchingMethod::Linear, BatchingMethod::Linear)
}

struct Outcome { ok: bool, prove_ms: f64, verify_ms: f64, size: usize, bits: u32, err: String }

fn prove_verify(items: &[(Inst, Wit)], pubi: Pub, tamper: Option<&dyn Fn(&mut [Vec<B>])>) -> Outcome {
    let trace = build_trace(items, tamper);
    let prover = FProver { o: opts(), p: pubi.clone() };
    let t0 = Instant::now();
    // en mode debogage, winterfell panique sur une trace invalide : panique attendue, rendue muette ici seulement
    let prev = std::panic::take_hook();
    if std::env::var("VOIR_PANIQUES").is_err() { std::panic::set_hook(Box::new(|_| {})); }
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prover.prove(trace)));
    std::panic::set_hook(prev);
    let prove_ms = t0.elapsed().as_secs_f64() * 1e3;
    let proof = match res {
        Ok(Ok(p)) => p,
        Ok(Err(e)) => return Outcome { ok: false, prove_ms, verify_ms: 0.0, size: 0, bits: 0, err: format!("prouveur: {e:?}") },
        Err(_) => return Outcome { ok: false, prove_ms, verify_ms: 0.0, size: 0, bits: 0, err: "prouveur: panique".into() },
    };
    let bits = proof.conjectured_security::<H>().bits();
    let size = proof.to_bytes().len();
    let min = winterfell::AcceptableOptions::MinConjecturedSecurity(90);
    let t1 = Instant::now();
    let v = winterfell::verify::<FalconAir, H, DefaultRandomCoin<H>, MerkleTree<H>>(proof, pubi, &min);
    let verify_ms = t1.elapsed().as_secs_f64() * 1e3;
    Outcome { ok: v.is_ok(), prove_ms, verify_ms, size, bits, err: v.err().map(|e| format!("verifieur: {e}")).unwrap_or_default() }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let quick = args.iter().any(|a| a == "quick");
    println!("threads rayon: {}", rayon::current_num_threads());
    // SEUL_K=k : mesure seule (3 preuves honnetes de k signatures), pour l'etude de passage a l'echelle
    if let Ok(k) = std::env::var("SEUL_K") {
        let k: usize = k.parse().unwrap();
        let ss: Vec<Sample> = (0..k as u64).into_par_iter().map(sample).collect();
        let items: Vec<(Inst, Wit)> = ss.iter().map(|s| { let i = instance(&s.vk, &s.sig, &s.msg); let w = witness(&i); (i, w) }).collect();
        let p = pub_of(&items.iter().map(|x| x.0.clone()).collect::<Vec<_>>());
        let mut ts: Vec<f64> = (0..3).map(|_| { let o = prove_verify(&items, p.clone(), None); assert!(o.ok); o.prove_ms }).collect();
        ts.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!("SEUL_K={k} preuve mediane {:.0} ms, {:.2} ms/signature", ts[1], ts[1] / k as f64);
        return;
    }

    // 1. second chemin : temoin entier + norme == verdict de fn-dsa, sur signatures valides et alterees
    let n2 = if quick { 20 } else { 200 };
    let samples: Vec<Sample> = (0..n2 as u64).into_par_iter().map(sample).collect();
    let mut agree = 0;
    let mut acc_ok = 0;
    for (j, s) in samples.iter().enumerate() {
        for alter in [false, true] {
            let mut msg = s.msg;
            if alter { msg[31] ^= 1; }
            let i = instance(&s.vk, &s.sig, &msg);
            let w = witness(&i);
            let a = native_ok(&i, &w);
            let b = ref_verify(&s.vk, &s.sig, &msg);
            if a == b { agree += 1; }
            if a && !alter { acc_ok += 1; }
            assert_eq!(a, b, "desaccord sur l'echantillon {j}, altere={alter}");
        }
    }
    println!("second chemin: {agree}/{} verdicts identiques a fn-dsa ({acc_ok} valides acceptes, {} alteres rejetes)", 2 * n2, n2);

    let mk = |s: &Sample| { let i = instance(&s.vk, &s.sig, &s.msg); let w = witness(&i); (i, w) };

    // 2. controles negatifs, 1 signature
    let s0 = &samples[0];
    let honest = vec![mk(s0)];
    let pub0 = pub_of(&[honest[0].0.clone()]);
    let mut lines = vec![];
    let o = prove_verify(&honest, pub0.clone(), None);
    lines.push(("honnete, 1 signature".to_string(), true, o));

    // a. message altere : c change, s2 garde, temoin recalcule honnetement (norme enorme)
    let mut m2 = s0.msg; m2[31] ^= 1;
    let ia = instance(&s0.vk, &s0.sig, &m2); let wa = witness(&ia);
    lines.push(("message altere (c d'un autre message)".into(), false, prove_verify(&[(ia.clone(), wa)], pub_of(&[ia]), None)));

    // b. cle publique d'un autre signataire
    let other = &samples[1];
    let mut ib = honest[0].0.clone();
    ib.h = instance(&other.vk, &other.sig, &other.msg).h;
    let wb = witness(&ib);
    lines.push(("cle publique d'un autre signataire".into(), false, prove_verify(&[(ib.clone(), wb)], pub_of(&[ib]), None)));

    // c. signature forgee : s2 aleatoire petit (|s2| <= 100), s1 = c - s2 h calcule honnetement
    let mut ic = honest[0].0.clone();
    let mut st = 0x9E3779B97F4A7C15u64;
    for x in ic.s2.iter_mut() { st ^= st << 13; st ^= st >> 7; st ^= st << 17; *x = (st % 201) as i64 - 100; }
    let wc = witness(&ic);
    lines.push(("signature forgee (s2 aleatoire, |s2| <= 100)".into(), false, prove_verify(&[(ic, wc)], pub0.clone(), None)));

    // d. polynome falsifie : s1 decale de 1 au degre 0, U corrige par division par q DANS LE CORPS
    //    l'egalite polynomiale tient alors modulo p ; seule la borne de U peut l'arreter
    let r511 = NN - 1;
    let tam_d = |cols: &mut [Vec<B>]| tamper_s1u(cols, 0);
    lines.push(("polynome falsifie : s1 + 1 (bits et marge recalcules), U + 1/q dans le corps".into(), false, prove_verify(&honest, pub0.clone(), Some(&tam_d))));

    // e. bit de norme : la marge annoncee est augmentee (bits de la marge forces a 1)
    let tam_e = move |cols: &mut [Vec<B>]| { for j in 0..26 { cols[TB + j][r511] = B::ONE; } };
    lines.push(("marge de norme falsifiee (bits a 1)".into(), false, prove_verify(&honest, pub0.clone(), Some(&tam_e))));

    // f. coefficient de s2 hors borne L-infini (841) avec decomposition honnete modulo 2^11
    let mut iff = honest[0].0.clone();
    iff.s2[0] = 841;
    let wf = witness(&iff);
    lines.push(("s2_0 = 841 (hors borne 840)".into(), false, prove_verify(&[(iff, wf)], pub0.clone(), None)));

    // g. evaluation publique fausse : h_k public modifie d'une unite, trace honnete
    let mut pg = pub0.clone(); pg.h[0][300] += B::ONE;
    lines.push(("h public modifie d'une unite".into(), false, prove_verify(&honest, pg, None)));

    println!("\n| Cas | attendu | verdict | preuve ms | verif ms | octets | bits | detail |\n|---|---|---|---|---|---|---|---|");
    let mut all_good = true;
    for (name, exp, o) in &lines {
        let good = o.ok == *exp;
        all_good &= good;
        println!("| {} | {} | {} | {:.0} | {:.1} | {} | {} | {} |", name, if *exp {"accepte"} else {"rejete"},
            if o.ok {"accepte"} else {"rejete"}, o.prove_ms, o.verify_ms, o.size, o.bits, o.err.replace('|', "/"));
    }
    assert!(all_good, "un controle a echoue");

    // 3. mesures 1, 16, 64, 256 signatures (+ rejet d'une seule signature falsifiee parmi K)
    let ks: &[usize] = if quick { &[1, 16] } else { &[1, 16, 64, 256] };
    let kmax = *ks.last().unwrap();
    let more: Vec<Sample> = (n2 as u64..(n2 + kmax) as u64).into_par_iter().map(sample).collect();
    let all: Vec<(Inst, Wit)> = more.par_iter().map(mk).collect();
    assert!(all.iter().all(|(i, w)| native_ok(i, w)));
    println!("\n| K signatures | lignes | cellules principales | cellules aux (base) | preuve ms (8 fils) | us/cellule | verif ms | octets | bits | K-1 honnetes + 1 falsifiee |\n|---|---|---|---|---|---|---|---|---|---|");
    for &k in ks {
        let items = &all[..k];
        let p = pub_of(&items.iter().map(|x| x.0.clone()).collect::<Vec<_>>());
        let mut ts = vec![];
        let mut last = None;
        for _ in 0..3 { let o = prove_verify(items, p.clone(), None); assert!(o.ok, "{}", o.err); ts.push(o.prove_ms); last = Some(o); }
        ts.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let o = last.unwrap();
        // une signature falsifiee au milieu du lot (s1 + 1, U + 1/q) : tout le lot doit tomber
        let tam = move |cols: &mut [Vec<B>]| tamper_s1u(cols, k / 2);
        let bad = prove_verify(items, p, Some(&tam));
        assert!(!bad.ok);
        let rows = k * NN;
        let cells = rows * W;
        let auxc = rows * AUX_W * 2;
        println!("| {} | {} | {} | {} | {:.0} | {:.3} | {:.1} | {} | {} | rejete |", k, rows, cells, auxc, ts[1],
            ts[1] * 1e3 / (cells + auxc) as f64, o.verify_ms, o.size, o.bits);
    }
}
