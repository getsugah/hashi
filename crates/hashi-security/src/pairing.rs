//! Primitives du protocole d'appairage par comparaison de code (SAS à engagement).
//!
//! Construction documentée (famille SAS-MCA de Vaudenay, comme Bluetooth « Numeric Comparison »
//! et ZRTP), exécutée dans le canal TLS mutuel où les deux identifiants sont authentifiés :
//!
//! 1. L'initiateur A envoie `C = SHA-256("hashi-pair-v1" ‖ idA ‖ idB ‖ Na)`.
//! 2. Le répondeur B renvoie son aléa `Nb`.
//! 3. A révèle `Na` ; B vérifie `C`.
//! 4. Chacun calcule `code = SHA-256("hashi-sas-v1" ‖ idA ‖ idB ‖ Na ‖ Nb) mod 10⁴`.
//!
//! A s'engage avant de connaître Nb et B choisit Nb avant de connaître Na : un attaquant placé
//! au milieu ne peut pas ajuster ses valeurs pour obtenir le même code des deux côtés.
//! Sa probabilité de succès est de 1/10 000 par tentative, et chaque tentative est visible.
//! Tous les champs ont une longueur fixe (identifiants de 52 octets, aléas de 32 octets),
//! donc la concaténation est sans ambiguïté.

use ring::digest::{Context, SHA256};
use ring::rand::{SecureRandom, SystemRandom};

use crate::identity::InstanceId;

pub const NONCE_LEN: usize = 32;
pub type Nonce = [u8; NONCE_LEN];
/// Nombre de chiffres du code de vérification.
pub const CODE_DIGITS: usize = 4;

const COMMIT_LABEL: &[u8] = b"hashi-pair-v1";
const SAS_LABEL: &[u8] = b"hashi-sas-v1";

pub fn random_nonce() -> Nonce {
    let mut n = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut n)
        .expect("générateur aléatoire du système indisponible");
    n
}

/// Identifiant aléatoire de session (128 bits, hexadécimal).
pub fn random_session_id() -> String {
    let mut n = [0u8; 16];
    SystemRandom::new()
        .fill(&mut n)
        .expect("générateur aléatoire du système indisponible");
    to_hex(&n)
}

pub fn commitment(initiator: &InstanceId, responder: &InstanceId, na: &Nonce) -> [u8; 32] {
    let mut ctx = Context::new(&SHA256);
    ctx.update(COMMIT_LABEL);
    ctx.update(initiator.as_str().as_bytes());
    ctx.update(responder.as_str().as_bytes());
    ctx.update(na);
    ctx.finish().as_ref().try_into().expect("SHA-256 : 32 octets")
}

/// Vérification en temps constant de l'engagement.
pub fn verify_commitment(initiator: &InstanceId, responder: &InstanceId, na: &Nonce, expected: &[u8; 32]) -> bool {
    let actual = commitment(initiator, responder, na);
    actual.iter().zip(expected).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

/// Code à 4 chiffres affiché sur les deux machines.
pub fn sas_code(initiator: &InstanceId, responder: &InstanceId, na: &Nonce, nb: &Nonce) -> String {
    let mut ctx = Context::new(&SHA256);
    ctx.update(SAS_LABEL);
    ctx.update(initiator.as_str().as_bytes());
    ctx.update(responder.as_str().as_bytes());
    ctx.update(na);
    ctx.update(nb);
    let h = ctx.finish();
    let v = u32::from_be_bytes(h.as_ref()[..4].try_into().expect("4 octets")) % 10_000;
    format!("{v:0CODE_DIGITS$}")
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Décode exactement `N` octets hexadécimaux.
pub fn from_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out[i] = (hi * 16 + lo) as u8;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(c: char) -> InstanceId {
        InstanceId::parse(&format!("{}a", c.to_string().repeat(51))).unwrap()
    }

    #[test]
    fn honest_run_gives_identical_codes() {
        let (a, b) = (id('a'), id('b'));
        let na = random_nonce();
        let c = commitment(&a, &b, &na);
        let nb = random_nonce();
        assert!(verify_commitment(&a, &b, &na, &c));
        let code_a = sas_code(&a, &b, &na, &nb);
        let code_b = sas_code(&a, &b, &na, &nb);
        assert_eq!(code_a, code_b);
        assert_eq!(code_a.len(), 4);
        assert!(code_a.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn commitment_binds_nonce_and_identities() {
        let (a, b, m) = (id('a'), id('b'), id('m'));
        let na = [1u8; 32];
        let c = commitment(&a, &b, &na);
        assert!(!verify_commitment(&a, &b, &[2u8; 32], &c));
        assert!(!verify_commitment(&m, &b, &na, &c));
        assert!(!verify_commitment(&a, &m, &na, &c));
        assert!(!verify_commitment(&b, &a, &na, &c));
    }

    #[test]
    fn man_in_the_middle_sees_different_codes() {
        // M intercepte : A ↔ M (M joue B avec l'identité m1) et M ↔ B (M joue A avec m2).
        // Les identités observées dans TLS diffèrent, donc les codes diffèrent même si M relaie
        // tous les aléas à l'identique (aléas fixés pour un test déterministe).
        let (a, b, m1, m2) = (id('a'), id('b'), id('m'), id('n'));
        let (na, nb) = ([7u8; 32], [9u8; 32]);
        let code_seen_by_a = sas_code(&a, &m1, &na, &nb);
        let code_seen_by_b = sas_code(&m2, &b, &na, &nb);
        assert_ne!(code_seen_by_a, code_seen_by_b);
    }

    #[test]
    fn mitm_success_rate_is_about_one_in_ten_thousand() {
        // L'attaquant ne contrôle pas le couple (Na, Nb) du côté où il s'est engagé en premier :
        // simulation statistique, les codes coïncident environ 1 fois sur 10 000.
        let (a, b, m1, m2) = (id('a'), id('b'), id('m'), id('n'));
        let trials = 200_000u32;
        let mut hits = 0;
        for i in 0..trials {
            let mut na = [0u8; 32];
            na[..4].copy_from_slice(&i.to_be_bytes());
            let mut nb = na;
            nb[31] = 1;
            if sas_code(&a, &m1, &na, &nb) == sas_code(&m2, &b, &na, &nb) {
                hits += 1;
            }
        }
        assert!(hits < 60, "{hits} coïncidences sur {trials}");
    }

    #[test]
    fn hex_roundtrip_and_rejects() {
        let n = random_nonce();
        assert_eq!(from_hex::<32>(&to_hex(&n)), Some(n));
        assert_eq!(from_hex::<2>("0aff"), Some([0x0a, 0xff]));
        assert_eq!(from_hex::<2>("0af"), None);
        assert_eq!(from_hex::<2>("zzzz"), None);
        assert_eq!(from_hex::<2>("0é"), None);
        assert_eq!(random_session_id().len(), 32);
    }
}
