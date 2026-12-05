use std::time::Instant;
use winterfell::{
    crypto::{hashers::Blake3_256, DefaultRandomCoin, MerkleTree},
    math::{fields::f64::BaseElement, FieldElement, ToElements},
    matrix::ColMatrix,
    Air, AirContext, Assertion, AuxRandElements, BatchingMethod, CompositionPoly,
    CompositionPolyTrace, DefaultConstraintCommitment, DefaultConstraintEvaluator,
    DefaultTraceLde, EvaluationFrame, FieldExtension, PartitionOptions, ProofOptions, Prover,
    StarkDomain, Trace, TraceInfo, TracePolyTable, TraceTable, TransitionConstraintDegree,
};

const W: usize = 32;
type B = BaseElement;
type H = Blake3_256<B>;

#[derive(Clone)]
struct Pub { first: Vec<B>, last: Vec<B> }
impl ToElements<B> for Pub {
    fn to_elements(&self) -> Vec<B> { let mut v = self.first.clone(); v.extend(&self.last); v }
}
struct MyAir { ctx: AirContext<B>, p: Pub }
impl Air for MyAir {
    type BaseField = B;
    type PublicInputs = Pub;
    fn new(ti: TraceInfo, p: Pub, o: ProofOptions) -> Self {
        assert_eq!(W, ti.width());
        let d = vec![TransitionConstraintDegree::new(3); W];
        MyAir { ctx: AirContext::new(ti, d, 2 * W, o), p }
    }
    fn evaluate_transition<E: FieldElement + From<B>>(&self, f: &EvaluationFrame<E>, _p: &[E], r: &mut [E]) {
        for j in 0..W {
            let c = f.current()[j];
            r[j] = f.next()[j] - (c.exp(3u32.into()) + E::from(42u32 + j as u32));
        }
    }
    fn get_assertions(&self) -> Vec<Assertion<B>> {
        let l = self.trace_length() - 1;
        let mut a = vec![];
        for j in 0..W {
            a.push(Assertion::single(j, 0, self.p.first[j]));
            a.push(Assertion::single(j, l, self.p.last[j]));
        }
        a
    }
    fn context(&self) -> &AirContext<B> { &self.ctx }
}

struct MyProver { o: ProofOptions }
impl Prover for MyProver {
    type BaseField = B;
    type Air = MyAir;
    type Trace = TraceTable<B>;
    type HashFn = H;
    type VC = MerkleTree<H>;
    type RandomCoin = DefaultRandomCoin<H>;
    type TraceLde<E: FieldElement<BaseField = B>> = DefaultTraceLde<E, H, Self::VC>;
    type ConstraintCommitment<E: FieldElement<BaseField = B>> = DefaultConstraintCommitment<E, H, Self::VC>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = B>> = DefaultConstraintEvaluator<'a, MyAir, E>;
    fn get_pub_inputs(&self, t: &Self::Trace) -> Pub {
        let l = t.length() - 1;
        Pub { first: (0..W).map(|j| t.get(j, 0)).collect(), last: (0..W).map(|j| t.get(j, l)).collect() }
    }
    fn options(&self) -> &ProofOptions { &self.o }
    fn new_trace_lde<E: FieldElement<BaseField = B>>(&self, ti: &TraceInfo, m: &ColMatrix<B>, d: &StarkDomain<B>, po: PartitionOptions) -> (Self::TraceLde<E>, TracePolyTable<E>) {
        DefaultTraceLde::new(ti, m, d, po)
    }
    fn build_constraint_commitment<E: FieldElement<BaseField = B>>(&self, c: CompositionPolyTrace<E>, n: usize, d: &StarkDomain<B>, po: PartitionOptions) -> (Self::ConstraintCommitment<E>, CompositionPoly<E>) {
        DefaultConstraintCommitment::new(c, n, d, po)
    }
    fn new_evaluator<'a, E: FieldElement<BaseField = B>>(&self, air: &'a MyAir, aux: Option<AuxRandElements<E>>, c: winterfell::ConstraintCompositionCoefficients<E>) -> Self::ConstraintEvaluator<'a, E> {
        DefaultConstraintEvaluator::new(air, aux, c)
    }
}

fn build(n: usize) -> TraceTable<B> {
    let mut t = TraceTable::new(W, n);
    t.fill(
        |s| for j in 0..W { s[j] = B::new(3 + j as u64); },
        |_, s| for j in 0..W { s[j] = s[j].exp(3u64.into()) + B::new(42 + j as u64); },
    );
    t
}

fn main() {
    let opts = ProofOptions::new(32, 8, 16, FieldExtension::Quadratic, 8, 31, BatchingMethod::Linear, BatchingMethod::Linear);
    println!("threads rayon: {}", rayon::current_num_threads());
    println!("| lignes | cellules | preuve ms | verif ms | taille octets | securite conjecturee (bits) |\n|---|---|---|---|---|---|");
    let mut last_ns = 0.0;
    for lg in 14..=20 {
        let n = 1usize << lg;
        let t0 = Instant::now();
        let trace = build(n);
        let prover = MyProver { o: opts.clone() };
        let proof = prover.prove(trace).unwrap();
        let tp = t0.elapsed().as_secs_f64() * 1e3;
        let sec = proof.conjectured_security::<H>();
        let bytes = proof.to_bytes();
        let size = bytes.len();
        let pubin = prover.get_pub_inputs(&build(n));
        let min = winterfell::AcceptableOptions::MinConjecturedSecurity(90);
        let v = |pr, p: Pub| winterfell::verify::<MyAir, H, DefaultRandomCoin<H>, MerkleTree<H>>(pr, p, &min);
        let t1 = Instant::now();
        let ok = v(proof.clone(), pubin.clone());
        let tv = t1.elapsed().as_secs_f64() * 1e3;
        assert!(ok.is_ok(), "preuve valide rejetee: {:?}", ok);
        let mut bad = pubin.clone();
        bad.last[W - 1] = bad.last[W - 1] + B::new(1);
        let rej = v(proof, bad).is_err();
        println!("| 2^{} = {} | {} | {:.0} | {:.1} | {} | {} |  rejet_fausse_assertion={}", lg, n, n * W, tp, tv, size, sec.bits(), rej);
        assert!(rej);
        last_ns = tp * 1e6 / (n * W) as f64;
    }
    println!("ns/cellule (plus grande taille, preuve+trace): {:.0}", last_ns);
}
