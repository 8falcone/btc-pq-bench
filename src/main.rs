//! btc-pq-bench, phase 1 : tailles et temps de verification d'un bloc simule.
//! Uniquement des briques standard : BIP340 (k256), FIPS 204 (ml-dsa), FIPS 206 projet (fn-dsa), FIPS 205 (slh-dsa).
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::time::Instant;

const N_TX: usize = 2000;
const N_SIG: usize = 3000; // ~1,5 entree par transaction
const N_KEYS: usize = 64; // cles distinctes, reutilisees en tourniquet
const REPEATS: usize = 5;

/// Une entree a verifier : octets bruts tels qu'ils arrivent sur le reseau.
struct Input { pk: Vec<u8>, sig: Vec<u8>, msg: [u8; 32] }

trait Scheme: Sync {
    fn name(&self) -> &'static str;
    /// Genere les entrees ; `unique` signatures reellement distinctes, puis tuilage.
    fn make(&self, msgs: &[[u8; 32]], unique: usize) -> Vec<Input>;
    /// Verification complete depuis les octets (decodage inclus).
    fn verify(&self, i: &Input) -> bool;
    /// La cle publique est-elle dans la sortie depensee (Taproot) plutot que dans le temoin ?
    fn pk_in_output(&self) -> bool { false }
}

fn seed(tag: &str, i: usize) -> [u8; 32] {
    Sha256::new().chain_update(tag).chain_update((i as u64).to_le_bytes()).finalize().into()
}

fn tile(base: Vec<Input>, msgs: &[[u8; 32]]) -> Vec<Input> {
    // Les signatures au-dela de `unique` reprennent une (pk, sig, msg) deja produite :
    // aucun cache cote verification, donc le cout mesure reste celui de N_SIG verifications.
    (0..msgs.len()).map(|j| { let b = &base[j % base.len()]; Input { pk: b.pk.clone(), sig: b.sig.clone(), msg: b.msg } }).collect()
}

// ---------- BIP340 Schnorr (reference actuelle) ----------
struct Schnorr;
impl Scheme for Schnorr {
    fn name(&self) -> &'static str { "Schnorr BIP340 (k256, pur Rust)" }
    fn pk_in_output(&self) -> bool { true }
    fn make(&self, msgs: &[[u8; 32]], _u: usize) -> Vec<Input> {
        msgs.iter().enumerate().map(|(j, m)| {
            let sk = k256::schnorr::SigningKey::from_bytes(&seed("schnorr", j % N_KEYS).into()).unwrap();
            let sig = sk.sign_raw(m, &seed("aux", j)).unwrap();
            Input { pk: sk.verifying_key().to_bytes().to_vec(), sig: sig.to_bytes().to_vec(), msg: *m }
        }).collect()
    }
    fn verify(&self, i: &Input) -> bool {
        let Ok(vk) = k256::schnorr::VerifyingKey::from_bytes(i.pk.as_slice().try_into().unwrap()) else { return false };
        let Ok(sb) = <[u8; 64]>::try_from(i.sig.as_slice()) else { return false };
        let Ok(sig) = k256::schnorr::Signature::from_bytes(&sb) else { return false };
        vk.verify_raw(&i.msg, &sig).is_ok()
    }
}

// ---------- BIP340 via libsecp256k1 (code C de Bitcoin Core) ----------
struct Secp;
impl Scheme for Secp {
    fn name(&self) -> &'static str { "Schnorr BIP340 (libsecp256k1)" }
    fn pk_in_output(&self) -> bool { true }
    fn make(&self, msgs: &[[u8; 32]], _u: usize) -> Vec<Input> {
        msgs.iter().enumerate().map(|(j, m)| {
            let kp = secp256k1::Keypair::from_seckey_byte_array(seed("schnorr", j % N_KEYS)).unwrap();
            let sig = secp256k1::schnorr::sign_with_aux_rand(m, &kp, &seed("aux", j));
            Input { pk: kp.x_only_public_key().0.serialize().to_vec(), sig: sig.to_byte_array().to_vec(), msg: *m }
        }).collect()
    }
    fn verify(&self, i: &Input) -> bool {
        let Ok(pb) = <[u8; 32]>::try_from(i.pk.as_slice()) else { return false };
        let Ok(vk) = secp256k1::XOnlyPublicKey::from_byte_array(pb) else { return false };
        let Ok(sb) = <[u8; 64]>::try_from(i.sig.as_slice()) else { return false };
        secp256k1::schnorr::verify(&secp256k1::schnorr::Signature::from_byte_array(sb), &i.msg, &vk).is_ok()
    }
}

// ---------- ML-DSA (FIPS 204) ----------
struct MlDsa<P>(&'static str, std::marker::PhantomData<P>);
impl<P: ml_dsa::MlDsaParams + Sync + Send> Scheme for MlDsa<P> {
    fn name(&self) -> &'static str { self.0 }
    fn make(&self, msgs: &[[u8; 32]], u: usize) -> Vec<Input> {
        use ml_dsa::signature::Keypair;
        let keys: Vec<_> = (0..N_KEYS).map(|k| ml_dsa::SigningKey::<P>::from_seed(&seed("mldsa", k).into())).collect();
        let base = msgs[..u].par_iter().enumerate().map(|(j, m)| {
            let sk = &keys[j % N_KEYS];
            let sig = sk.expanded_key().sign_deterministic(m, &[]).unwrap();
            Input { pk: sk.verifying_key().encode().to_vec(), sig: sig.encode().to_vec(), msg: *m }
        }).collect();
        tile(base, msgs)
    }
    fn verify(&self, i: &Input) -> bool {
        let Ok(pk) = ml_dsa::EncodedVerifyingKey::<P>::try_from(i.pk.as_slice()) else { return false };
        let Ok(sb) = ml_dsa::EncodedSignature::<P>::try_from(i.sig.as_slice()) else { return false };
        let Some(sig) = ml_dsa::Signature::<P>::decode(&sb) else { return false };
        ml_dsa::VerifyingKey::<P>::decode(&pk).verify_with_context(&i.msg, &[], &sig)
    }
}

// ---------- FN-DSA (Falcon, FIPS 206 en projet) ----------
struct FnDsa(&'static str, u32);
impl Scheme for FnDsa {
    fn name(&self) -> &'static str { self.0 }
    fn make(&self, msgs: &[[u8; 32]], u: usize) -> Vec<Input> {
        use fn_dsa::*;
        let logn = self.1;
        let keys: Vec<(Vec<u8>, Vec<u8>)> = (0..N_KEYS).into_par_iter().map(|_| {
            let mut kg = KeyPairGeneratorStandard::default();
            let mut s = vec![0u8; sign_key_size(logn)];
            let mut v = vec![0u8; vrfy_key_size(logn)];
            kg.keygen(logn, &mut rand_core06::OsRng, &mut s, &mut v);
            (s, v)
        }).collect();
        let base = msgs[..u].par_iter().enumerate().map(|(j, m)| {
            let (s, v) = &keys[j % N_KEYS];
            let mut sk = SigningKeyStandard::decode(s).unwrap();
            let mut sig = vec![0u8; signature_size(logn)];
            sk.sign(&mut rand_core06::OsRng, &DOMAIN_NONE, &HASH_ID_RAW, m, &mut sig);
            Input { pk: v.clone(), sig, msg: *m }
        }).collect();
        tile(base, msgs)
    }
    fn verify(&self, i: &Input) -> bool {
        use fn_dsa::*;
        match VerifyingKeyStandard::decode(&i.pk) {
            Some(vk) => vk.verify(&i.sig, &DOMAIN_NONE, &HASH_ID_RAW, &i.msg),
            None => false,
        }
    }
}

// ---------- SLH-DSA (FIPS 205) ----------
struct SlhDsa<P>(&'static str, usize, std::marker::PhantomData<P>);
impl<P: slh_dsa::ParameterSet + Sync + Send> Scheme for SlhDsa<P> {
    fn name(&self) -> &'static str { self.0 }
    fn make(&self, msgs: &[[u8; 32]], u: usize) -> Vec<Input> {
        use ml_dsa::signature::Keypair;
        let n = self.1;
        let keys: Vec<_> = (0..N_KEYS.min(u)).into_par_iter().map(|k| {
            let s = seed("slh", k); let p = seed("slhprf", k); let q = seed("slhpk", k);
            slh_dsa::SigningKey::<P>::slh_keygen_internal(&s[..n], &p[..n], &q[..n])
        }).collect();
        let base = msgs[..u].par_iter().enumerate().map(|(j, m)| {
            let sk = &keys[j % keys.len()];
            let sig = sk.try_sign_with_context(m, &[], None).unwrap();
            Input { pk: sk.verifying_key().to_bytes().to_vec(), sig: sig.to_bytes().to_vec(), msg: *m }
        }).collect();
        tile(base, msgs)
    }
    fn verify(&self, i: &Input) -> bool {
        let Ok(vk) = slh_dsa::VerifyingKey::<P>::try_from(i.pk.as_slice()) else { return false };
        let Ok(sig) = slh_dsa::Signature::<P>::try_from(i.sig.as_slice()) else { return false };
        vk.try_verify_with_context(&i.msg, &[], &sig).is_ok()
    }
}

// ---------- Poids du bloc ----------
// Hypotheses (documentees dans RESEARCH_LOG.md) : transaction type 1,5 entree / 2 sorties.
// Hors temoin : 10,5 o d'en-tete + 41 o par entree + 43 o par sortie P2TR (cle x-only 32 o ou empreinte 32 o).
// Temoin : 1 o (nombre d'elements) + varint + sig, et pour les schemas PQ + varint + cle publique
// (la sortie engage seulement une empreinte de 32 o, la cle est revelee a la depense).
fn varint(n: usize) -> usize { if n < 0xfd { 1 } else if n <= 0xffff { 3 } else { 5 } }
fn block_weight(pk: usize, sig: usize, pk_in_output: bool) -> (f64, f64) {
    let n_out = 2 * N_TX;
    let base = 80 + 3 + N_TX * 10 + N_TX / 2 + N_SIG * 41 + n_out * 43; // en-tete de bloc + compteur tx
    let wit_in = 1 + varint(sig) + sig + if pk_in_output { 0 } else { varint(pk) + pk };
    let wit = N_TX * 2 + N_SIG * wit_in; // marqueur + drapeau segwit par tx
    let bytes = (base + wit) as f64;
    let wu = (base * 4 + wit) as f64;
    (bytes / 1e6, wu / 1e6)
}

fn median(mut v: Vec<f64>) -> f64 { v.sort_by(|a, b| a.partial_cmp(b).unwrap()); v[v.len() / 2] }

fn main() {
    let msgs: Vec<[u8; 32]> = (0..N_SIG).map(|j| seed("sighash", j)).collect();
    let schemes: Vec<(Box<dyn Scheme>, usize)> = vec![
        (Box::new(Schnorr), N_SIG),
        (Box::new(Secp), N_SIG),
        (Box::new(MlDsa::<ml_dsa::MlDsa44>("ML-DSA-44", Default::default())), N_SIG),
        (Box::new(MlDsa::<ml_dsa::MlDsa65>("ML-DSA-65", Default::default())), N_SIG),
        (Box::new(FnDsa("FN-DSA-512", fn_dsa::FN_DSA_LOGN_512)), N_SIG),
        (Box::new(FnDsa("FN-DSA-1024", fn_dsa::FN_DSA_LOGN_1024)), N_SIG),
        (Box::new(SlhDsa::<slh_dsa::Sha2_128s>("SLH-DSA-SHA2-128s", 16, Default::default())), 256),
        (Box::new(SlhDsa::<slh_dsa::Sha2_128f>("SLH-DSA-SHA2-128f", 16, Default::default())), 1024),
    ];
    println!("threads rayon = {}, transactions = {N_TX}, signatures = {N_SIG}, repetitions = {REPEATS} (mediane)", rayon::current_num_threads());
    println!("| Schema | pk (o) | sig (o) | sigs uniques | bloc (Mo) | poids (MWU, limite 4) | verif 1 fil (ms) | verif {} fils (ms) | us/sig 1 fil |", rayon::current_num_threads());
    println!("|---|---|---|---|---|---|---|---|---|");
    let only = std::env::args().nth(1).unwrap_or_default();
    for (s, unique) in schemes.iter().filter(|(s, _)| s.name().contains(only.as_str())) {
        let t0 = Instant::now();
        let inputs = s.make(&msgs, *unique);
        let tgen = t0.elapsed().as_secs_f64();
        assert!(inputs.iter().all(|i| s.verify(i)), "{} : une signature valide est rejetee", s.name());
        // Controle positif : une signature alteree doit etre rejetee.
        let mut bad = Input { pk: inputs[0].pk.clone(), sig: inputs[0].sig.clone(), msg: inputs[0].msg };
        bad.msg[0] ^= 1;
        assert!(!s.verify(&bad), "{} : message altere accepte", s.name());
        let mono = median((0..REPEATS).map(|_| { let t = Instant::now(); assert!(inputs.iter().all(|i| s.verify(i))); t.elapsed().as_secs_f64() * 1e3 }).collect());
        let multi = median((0..REPEATS).map(|_| { let t = Instant::now(); assert!(inputs.par_iter().all(|i| s.verify(i))); t.elapsed().as_secs_f64() * 1e3 }).collect());
        let (pk, sig) = (inputs[0].pk.len(), inputs[0].sig.len());
        let (mb, mwu) = block_weight(pk, sig, s.pk_in_output());
        println!("| {} | {pk} | {sig} | {unique} | {mb:.2} | {mwu:.2} | {mono:.1} | {multi:.1} | {:.1} |", s.name(), mono * 1e3 / N_SIG as f64);
        eprintln!("  ({} : generation {tgen:.1} s)", s.name());
    }
}
