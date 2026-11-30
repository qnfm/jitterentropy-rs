use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};

// [PROOF D-COND] Pool π = SHAKE256 state; a block squeezes Z = SHAKE256(m)[0..64],
// outputs Z[0..32] (n_out = 256) and re-keys π := SHAKE256(CHAIN ‖ Z[32..64] ‖ …).
// Modelled as a vetted conditioner (A-2): h_out ≈ min(h_in, 256) (SP 800-90B
// §3.1.5.1.2, PROOF.md §7.2).
pub const OUTPUT_BLOCK_BYTES: usize = 64;

pub trait Conditioner {
    fn absorb(&mut self, bytes: &[u8]);
    fn finalize_block(self) -> [u8; OUTPUT_BLOCK_BYTES];
}

#[derive(Default)]
pub struct Shake256Conditioner {
    state: Shake256,
}

impl Conditioner for Shake256Conditioner {
    #[inline(always)]
    fn absorb(&mut self, bytes: &[u8]) {
        self.state.update(bytes);
    }

    fn finalize_block(self) -> [u8; OUTPUT_BLOCK_BYTES] {
        let mut reader = self.state.finalize_xof();
        let mut out = [0u8; OUTPUT_BLOCK_BYTES];
        reader.read(&mut out);
        out
    }
}
