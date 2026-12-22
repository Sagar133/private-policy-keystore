//! The keystore program of the draft ERC "Private Policy Keystore", run and proved with leanVM.
//!
//! The proofs are real but NOT zero knowledge: leanVM does not hide a proof's private inputs. Not audited.

pub mod case;
pub mod cells;
pub mod guest;
pub mod policy;
pub mod sphincs;
pub mod witness;

use case::{Case, PublicInputs};
use isa::{Program, Stats};
use lean_vm_core::cpu;
use witness::Hints;

/// Why a case was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The program ran and refused, so no proof of the case exists as given.
    Program(String),
    /// The case never reached the program: its parts do not have the shape of an input.
    Input(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Program(why) => write!(f, "program: {why}"),
            Self::Input(why) => write!(f, "input: {why}"),
        }
    }
}

pub struct Keystore {
    pub program: Program,
    pub store: [u8; 20],
}

impl Keystore {
    pub fn new(store: [u8; 20]) -> Self {
        Self {
            program: guest::program(&store),
            store,
        }
    }

    pub fn hints(&self, case: &Case) -> Result<Hints, Refusal> {
        witness::build(&self.store, case).map_err(Refusal::Input)
    }

    /// Runs the program without proving. Returns its number of steps.
    pub fn check(&self, case: &Case) -> Result<usize, Refusal> {
        let hints = self.hints(case)?;
        self.check_hints(&case.public_inputs, &hints)
    }

    pub fn check_hints(&self, inputs: &PublicInputs, hints: &Hints) -> Result<usize, Refusal> {
        // Inputs with no statement get one that cannot match, so that the program is what refuses them.
        let statement = witness::statement(inputs).unwrap_or([0; 32]);
        let run = cpu::execute(&self.program, &hints.0, cells::halves(&statement))
            .map_err(|e| Refusal::Program(e.to_string()))?;
        // A value read before anything wrote it would be the prover's to choose.
        assert!(
            run.unconstrained_reads.is_empty(),
            "the program read cells it never wrote"
        );
        Ok(run.cycles)
    }

    pub fn prove(&self, case: &Case) -> Result<(Vec<u8>, Stats), Refusal> {
        let hints = self.hints(case)?;
        let statement =
            witness::statement(&case.public_inputs).ok_or(Refusal::Input("no statement".into()))?;
        cpu::prove(
            &self.program,
            &hints.0,
            cells::halves(&statement),
            LOG_INV_RATE,
        )
        .map_err(|e| Refusal::Program(format!("{e:?}")))
    }

    /// Checks a proof from the public inputs alone.
    pub fn verify(&self, inputs: &PublicInputs, proof: &[u8]) -> bool {
        witness::statement(inputs)
            .is_some_and(|s| cpu::verify(&self.program, &cells::halves(&s), proof).is_ok())
    }
}

/// Rate 1/4: proofs of about a quarter megabyte.
const LOG_INV_RATE: usize = 2;
