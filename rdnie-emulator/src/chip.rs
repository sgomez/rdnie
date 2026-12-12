//! Card side of the CWA-14890 mutual authentication, with an ICC key pair and component
//! certificate chain generated at test time.

use std::{str::FromStr, sync::LazyLock};

use getrandom::{SysRng, rand_core::TryRng};
use rsa::{
    BoxedUint, PrivateKey, PublicKey,
    hazmat::{rsa_decrypt_and_check, rsa_encrypt},
    traits::PublicKeyParts,
};
use sha1::{Digest, Sha1};
use x509_cert::name::Name;

use super::{channel::CardChannel, issue::Issue};

/// Bytes of every RSA key in the handshake.
pub const KEY_LENGTH: usize = 128;
/// GET CHIP INFO answer; the driver left-pads it to 8 bytes.
pub const SERIAL: [u8; 7] = [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16];

const PUBLIC_EXPONENT: u32 = 65_537;
const SEED_LENGTH: usize = 32;
const HASH_LENGTH: usize = 20;
const PADDING_LENGTH: usize = KEY_LENGTH - SEED_LENGTH - HASH_LENGTH - 2;
const FRAME_START: u8 = 0x6A;
const FRAME_END: u8 = 0xBC;

/// Public half of a terminal key set the card accepts.
#[derive(Clone)]
pub struct TerminalKey {
    /// Card holder reference of the terminal certificate.
    pub chr: [u8; 8],
    /// Big-endian RSA modulus.
    pub modulus: Vec<u8>,
    /// Whether the key opens the user channel rather than the PIN channel.
    pub user: bool,
}

impl TerminalKey {
    fn public_key(&self) -> PublicKey {
        PublicKey::new(
            BoxedUint::from_be_slice_vartime(&self.modulus),
            BoxedUint::from(PUBLIC_EXPONENT),
        )
        .expect("terminal keys are valid RSA keys")
    }
}

/// Randomness the driver sent in one handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handshake {
    /// Terminal challenge of the external authentication.
    pub rnd_ifd: Vec<u8>,
    /// Terminal key-agreement half.
    pub kifd: Vec<u8>,
    /// Whether it arrived protected by an open channel.
    pub inside_channel: bool,
}

struct Pki {
    root: PublicKey,
    other_root: PublicKey,
    icc: PrivateKey,
    intermediate_certificate: Vec<u8>,
    component_certificate: Vec<u8>,
    foreign_intermediate_certificate: Vec<u8>,
    foreign_component_certificate: Vec<u8>,
}

static PKI: LazyLock<Pki> = LazyLock::new(|| {
    let [root, other_root, intermediate, other_intermediate, icc] =
        std::array::from_fn(|_| PrivateKey::new(&mut SysRng, KEY_LENGTH * 8).unwrap());
    let intermediate_public = intermediate.to_public_key();
    let icc_public = icc.to_public_key();
    Pki {
        root: root.to_public_key(),
        other_root: other_root.to_public_key(),
        intermediate_certificate: issue(&root, ROOT, INTERMEDIATE, &intermediate_public),
        component_certificate: issue(&intermediate, INTERMEDIATE, ICC, &icc_public),
        foreign_intermediate_certificate: issue(
            &other_root,
            ROOT,
            INTERMEDIATE,
            &intermediate_public,
        ),
        foreign_component_certificate: issue(&other_intermediate, INTERMEDIATE, ICC, &icc_public),
        icc,
    }
});

const ROOT: &str = "CN=Test component root,OU=AC RAIZ COMPONENTES,C=ES";
const INTERMEDIATE: &str = "CN=Test component CA,C=ES";
const ICC: &str = "CN=Test ICC";

fn issue(issuer_key: &PrivateKey, issuer: &str, subject: &str, key: &PublicKey) -> Vec<u8> {
    Issue {
        issuer: Name::from_str(issuer).unwrap(),
        subject: Name::from_str(subject).unwrap(),
        ca: subject != ICC,
    }
    .sign(1, key, issuer_key)
}

/// The X.509 component certificate the card stores at `3F00/601F`, signed by the test CA.
pub fn component_certificate() -> Vec<u8> {
    PKI.component_certificate.clone()
}

/// The test CA certificate the card stores at `3F00/6020`, signed by the test root.
pub fn intermediate_certificate() -> Vec<u8> {
    PKI.intermediate_certificate.clone()
}

/// A component certificate for the same ICC key, signed by a CA other than the test CA.
pub fn foreign_component_certificate() -> Vec<u8> {
    PKI.foreign_component_certificate.clone()
}

/// The test CA certificate, signed by a root other than the test root.
pub fn foreign_intermediate_certificate() -> Vec<u8> {
    PKI.foreign_intermediate_certificate.clone()
}

/// The public key of the test root the CA certificate chains to.
pub fn component_root_public_key() -> PublicKey {
    PKI.root.clone()
}

/// The public key of the root that signed the foreign CA certificate.
pub fn foreign_root_public_key() -> PublicKey {
    PKI.other_root.clone()
}

/// Handshake state between the commands of one mutual authentication.
pub struct Chip {
    terminals: Vec<TerminalKey>,
    terminal: Option<TerminalKey>,
    rnd_ifd: Option<[u8; 8]>,
    kicc: [u8; SEED_LENGTH],
    pub tamper_internal_authentication: bool,
    pub handshakes: Vec<Handshake>,
    pub internal_authentications: usize,
}

impl Chip {
    pub fn new(terminals: &[TerminalKey]) -> Self {
        Self {
            terminals: terminals.to_vec(),
            terminal: None,
            rnd_ifd: None,
            kicc: [0; SEED_LENGTH],
            tamper_internal_authentication: false,
            handshakes: Vec::new(),
            internal_authentications: 0,
        }
    }

    /// Whether the selected terminal key opens the user channel.
    pub fn user_terminal(&self) -> bool {
        self.terminal.as_ref().is_some_and(|terminal| terminal.user)
    }

    pub fn reset(&mut self) {
        self.terminal = None;
        self.rnd_ifd = None;
    }

    /// `MSE SET AT` data `83 0C <CHR padded to 12> 84 02 <key>`: selects the terminal key.
    pub fn select_terminal(&mut self, data: &[u8]) -> u16 {
        let [0x83, 0x0C, chr @ .., 0x84, 0x02, _, _] = data else {
            return 0x6A80;
        };
        self.terminal = self
            .terminals
            .iter()
            .find(|terminal| chr.ends_with(&terminal.chr))
            .cloned();
        if self.terminal.is_some() {
            0x9000
        } else {
            0x6A88
        }
    }

    /// Signs `6A ‖ PRND1 ‖ Kicc ‖ SHA-1(PRND1 ‖ Kicc ‖ RND.IFD ‖ CHR) ‖ BC` with the ICC key
    /// and encrypts `min(SIG, N.ICC − SIG)` for the terminal.
    pub fn internal_authenticate(&mut self, data: &[u8]) -> Result<Vec<u8>, u16> {
        let Some(terminal) = &self.terminal else {
            return Err(0x6985);
        };
        let rnd_ifd: [u8; 8] = data
            .get(..8)
            .filter(|_| data.len() == 16)
            .and_then(|rnd| rnd.try_into().ok())
            .ok_or(0x6A80_u16)?;
        let mut prnd1 = [0; PADDING_LENGTH];
        SysRng.try_fill_bytes(&mut prnd1).unwrap();
        SysRng.try_fill_bytes(&mut self.kicc).unwrap();
        let hash = Sha1::new()
            .chain_update(prnd1)
            .chain_update(self.kicc)
            .chain_update(data)
            .finalize();
        let mut kicc = self.kicc;
        if self.tamper_internal_authentication {
            kicc[0] ^= 0x01;
        }
        let frame = [&[FRAME_START][..], &prnd1, &kicc, &hash, &[FRAME_END]].concat();
        let icc = &PKI.icc;
        let sig = rsa_decrypt_and_check(icc, Some(&mut SysRng), &uint(&frame).unwrap())
            .expect("frame below the ICC modulus");
        let sigmin = (icc.n().as_ref() - &sig).min(sig);
        let answer = rsa_encrypt(&terminal.public_key(), &sigmin).unwrap();
        self.rnd_ifd = Some(rnd_ifd);
        self.internal_authentications += 1;
        Ok(left_padded(&answer))
    }

    /// Checks the terminal's `6A ‖ PRND2 ‖ Kifd ‖ SHA-1(PRND2 ‖ Kifd ‖ RND.ICC ‖ SN.ICC) ‖ BC`
    /// and derives the channel from it.
    pub fn external_authenticate(&mut self, data: &[u8], rnd_icc: [u8; 8]) -> Option<CardChannel> {
        let (Some(terminal), Some(rnd_ifd)) = (&self.terminal, self.rnd_ifd) else {
            return None;
        };
        let terminal_key = terminal.public_key();
        let sigmin = rsa_decrypt_and_check(&PKI.icc, Some(&mut SysRng), &uint(data)?).ok()?;
        let frame = [sigmin.clone(), terminal_key.n().as_ref() - &sigmin]
            .into_iter()
            .filter_map(|sig| rsa_encrypt(&terminal_key, &sig).ok())
            .map(|frame| left_padded(&frame))
            .find(|frame| frame[0] == FRAME_START && frame[KEY_LENGTH - 1] == FRAME_END)?;
        let prnd2 = &frame[1..=PADDING_LENGTH];
        let kifd = &frame[1 + PADDING_LENGTH..1 + PADDING_LENGTH + SEED_LENGTH];
        let hash = &frame[KEY_LENGTH - 1 - HASH_LENGTH..KEY_LENGTH - 1];
        let mut serial = [0; 8];
        serial[1..].copy_from_slice(&SERIAL);
        let expected = Sha1::new()
            .chain_update(prnd2)
            .chain_update(kifd)
            .chain_update(rnd_icc)
            .chain_update(serial)
            .finalize();
        if expected[..] != *hash {
            return None;
        }
        self.handshakes.push(Handshake {
            rnd_ifd: rnd_ifd.to_vec(),
            kifd: kifd.to_vec(),
            inside_channel: false,
        });
        let kifd: [u8; SEED_LENGTH] = kifd.try_into().unwrap();
        Some(CardChannel::derive(&self.kicc, &kifd, rnd_icc, rnd_ifd))
    }
}

fn uint(bytes: &[u8]) -> Option<BoxedUint> {
    BoxedUint::from_be_slice(bytes, u32::try_from(KEY_LENGTH * 8).unwrap()).ok()
}

fn left_padded(value: &BoxedUint) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    bytes[bytes.len() - KEY_LENGTH..].to_vec()
}
