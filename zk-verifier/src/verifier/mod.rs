pub mod error;
pub mod traits;

use k256::ecdsa::{RecoveryId, Signature};
use rust_common::log::{debug, error, info, trace};
use sha3::{Digest, Keccak256};
use tfhe::integer::ciphertext::IntegerProvenCompactCiphertextListConformanceParams;
use tfhe::prelude::{CiphertextList, Tagged};
use tfhe::safe_serialization::safe_deserialize_conformant;
use tfhe::zk::CompactPkeCrs;
use tfhe::{CompactPublicKey, FheTypes, ProvenCompactCiphertextList};
use traits::SerializeIndex;

use crate::signer::ecdsa::{CtMessageHash, SignCtExt, Signer};
use crate::signer::evm_address::EvmAddress;
use crate::verifier::error::{Result, VerifierError};

/// Largest serialized packed list accepted. The request body is capped at 2 MiB
/// and carries the list as hex.
const MAX_LIST_BYTES: u64 = 1 << 20;

/// Longest tfhe deserialization error passed on to the client and the log.
const MAX_ERROR_CHARS: usize = 256;

/// Most bits one batch holds, counted by [`value_bits`]. The SDK refuses to
/// send a larger batch.
const MAX_BATCH_BITS: u32 = 2048;

/// A verified, expanded ciphertext together with the per-ciphertext commitment
/// computed for it: `keccak256(ct_hash || ct_type || sz || acc_addr ||
/// chain_id_padded || contract_addr)`. The batch signature folds these hashes in
/// order, so each one travels with the ciphertext it belongs to rather than in a
/// side vector.
pub struct VerifiedCt {
    pub ct_bytes: Vec<u8>,
    pub ct_type: FheTypes,
    pub ct_hash: Vec<u8>,
    pub message_hash: CtMessageHash,
}

/// Result of the batch signing flow.
///
/// The whole batch is covered by a single `signature` over
/// `keccak256(hash_0 || hash_1 || ... || hash_n)`, where each `hash_i` is the
/// per-ciphertext message hash (see `SignCtExt::ct_message_hash`).
pub struct VerifiedBatch {
    pub cts: Vec<VerifiedCt>,
    pub signature: Signature,
    pub recid: RecoveryId,
}

pub struct Verifier {
    pub pk: CompactPublicKey,
    pub crs: CompactPkeCrs,
    signer: Signer,
}

impl Verifier {
    pub fn new(crs: CompactPkeCrs, pk: CompactPublicKey, signer: Signer) -> Self {
        debug!("Creating new verifier instance");
        info!("Verifier initialized with signer address: {}", EvmAddress::from(&signer));

        Self { pk, crs, signer }
    }

    /// Deserialize a caller's packed list and require it to match the network
    /// parameters, carry the public key's tag, be non-empty and hold at most
    /// [`MAX_BATCH_BITS`].
    ///
    /// The error text goes to the client.
    pub fn read_list(
        &self,
        bytes: &[u8],
    ) -> std::result::Result<ProvenCompactCiphertextList, String> {
        // Only packed lists are accepted, as the SDK builds them.
        let params = IntegerProvenCompactCiphertextListConformanceParams::from_crs_and_parameters(
            self.pk.parameters(),
            &self.crs,
        );

        let mut rest = bytes;
        let list: ProvenCompactCiphertextList =
            safe_deserialize_conformant(&mut rest, MAX_LIST_BYTES, &params).map_err(|e| {
                let reason: String = e.to_string().chars().take(MAX_ERROR_CHARS).collect();
                format!("failed to deserialize packed list: safe_deserialize failed: {reason}")
            })?;

        // The verifier stores the bytes as it received them.
        if !rest.is_empty() {
            return Err("packed list has trailing bytes".to_string());
        }

        // A list carries the tag of the key it was built with.
        if list.tag() != self.pk.tag() {
            return Err("packed list tag does not match the public key".to_string());
        }

        // The signer refuses an empty batch too. Refuse it before the proof check.
        if list.is_empty() {
            return Err("packed list is empty".to_string());
        }

        // The SDK sends no larger batch.
        let bits: Option<u32> =
            (0..list.len()).map(|index| list.get_kind_of(index).and_then(value_bits)).sum();
        match bits {
            Some(bits) if bits <= MAX_BATCH_BITS => Ok(list),
            Some(bits) => Err(format!("packed list holds {bits} bits, more than {MAX_BATCH_BITS}")),
            None => Err("packed list holds a value with no fixed bit width".to_string()),
        }
    }

    /// Verify the proof, expand the ciphertexts, and compute each ciphertext's
    /// per-ciphertext message hash.
    ///
    /// Returns the verified ciphertexts in submission order, each carrying its own
    /// `message_hash`.
    fn verify_and_expand(
        &self,
        proven_cts: ProvenCompactCiphertextList,
        account_addr: &str,
        security_zone: u8,
        chain_id: u32,
        contract_addr: &str,
    ) -> Result<Vec<VerifiedCt>> {
        let log_context = format!(
            "account: {}, security zone: {}, chain id: {}, contract: {}",
            account_addr, security_zone, chain_id, contract_addr
        );
        debug!("Starting verification for {}", log_context);
        let account_addr_bytes =
            hex::decode(account_addr.strip_prefix("0x").unwrap_or(account_addr))?;
        trace!("Decoded account address: {} bytes: {:?}", account_addr, account_addr_bytes);
        let contract_addr_bytes =
            hex::decode(contract_addr.strip_prefix("0x").unwrap_or(contract_addr))?;
        // An EVM address, exactly. An empty value would rebuild the metadata
        // layout that predates the contract field, and any other length is not
        // an address a contract could ever match.
        if contract_addr_bytes.len() != 20 {
            return Err(VerifierError::InvalidInput(format!(
                "contract_addr must be 20 bytes, got {}",
                contract_addr_bytes.len()
            )));
        }
        let metadata = Self::reconstruct_metadata(
            &account_addr_bytes,
            security_zone,
            chain_id,
            &contract_addr_bytes,
        );
        trace!("Reconstructed metadata: {:?}", metadata);

        let expander = {
            let _t = crate::telemetry::StepTimer::start("verify_and_expand");
            proven_cts.verify_and_expand(&self.crs, &self.pk, &metadata).map_err(|e| {
                error!("Failed to verify packed list: {}", e);
                // During the cutover every dApp on an older SDK lands here, so
                // the message says what the proof lacks and what to do. No
                // second verify against the previous layout: it would double
                // the CPU cost of a bad request.
                VerifierError::ProofVerificationError(format!(
                    "could not verify packed list: {e}; the proof metadata must end with \
                     contract_address (security_zone || account || chain_id || contract), a proof \
                     from an older @cofhe/sdk is built without it: upgrade the SDK"
                ))
            })?
        };

        debug!(
            "Successfully verified proof, processing {} ciphertexts for {}",
            expander.len(),
            log_context
        );
        // expand + hash are timed separately and accumulated across ciphertexts,
        // then recorded once per request after the loop (telemetry::record_step).
        let mut expand_elapsed = std::time::Duration::ZERO;
        let mut hash_elapsed = std::time::Duration::ZERO;
        let mut verified_cts = vec![];
        for i in 0..expander.len() {
            trace!("Processing ciphertext {}/{} for {}", i + 1, expander.len(), log_context);
            let expand_start = std::time::Instant::now();
            let (ct_type, ct_bytes) = expander
                .serialize_index(i)
                .map_err(|e| {
                    error!(
                        "Failed to expand ciphertext {}/{} for {}: {}",
                        i + 1,
                        expander.len(),
                        log_context,
                        e
                    );
                    VerifierError::InvalidInput(format!(
                        "unable to expand ct, index={} err={}",
                        i, e
                    ))
                })?
                .ok_or_else(|| {
                    error!(
                        "Missing ciphertext at index {}/{} for {}",
                        i + 1,
                        expander.len(),
                        log_context
                    );
                    VerifierError::InvalidInput(format!("could not get ct, index={}", i))
                })?;
            expand_elapsed += expand_start.elapsed();

            let hash_start = std::time::Instant::now();
            let ct_hash: [u8; 32] = Keccak256::digest(&ct_bytes).into();
            let ct_hash = ct_hash.to_vec();
            trace!(
                "Generated hash for ciphertext {}/{} for {}: 0x{}",
                i + 1,
                expander.len(),
                log_context,
                hex::encode(&ct_hash)
            );

            let message_hash = self.signer.ct_message_hash(
                &ct_hash,
                ct_type,
                security_zone,
                &account_addr_bytes,
                chain_id,
                &contract_addr_bytes,
            );
            hash_elapsed += hash_start.elapsed();

            verified_cts.push(VerifiedCt { ct_bytes, ct_type, ct_hash, message_hash });
        }
        crate::telemetry::record_step("expand", expand_elapsed);
        // "hash", not "sign": building the per-ct commitments is all that happens
        // here. The signing itself is timed in verify_and_sign_batch below, where
        // sign_batch is actually called.
        crate::telemetry::record_step("hash", hash_elapsed);

        Ok(verified_cts)
    }

    /// Batch flow: verify and produce a **single signature** over the whole batch.
    ///
    /// The signature covers `keccak256(hash_0 || hash_1 || ... || hash_n)`, where
    /// each `hash_i` is the per-ciphertext message hash. Since each `hash_i`
    /// already binds `contract_addr`, the batch digest inherits that binding.
    // Not public: a list reaches the proof check only through `read_list`.
    #[metrics_utils_macros::measured_function()]
    pub(crate) fn verify_and_sign_batch(
        &self,
        proven_cts: ProvenCompactCiphertextList,
        account_addr: &str,
        security_zone: u8,
        chain_id: u32,
        contract_addr: &str,
    ) -> Result<VerifiedBatch> {
        let cts = self.verify_and_expand(
            proven_cts,
            account_addr,
            security_zone,
            chain_id,
            contract_addr,
        )?;

        // Sign the whole batch with a single signature over
        // keccak256(hash_0 || hash_1 || ... || hash_n).
        let (signature, recid) = {
            let _t = crate::telemetry::StepTimer::start("sign");
            let ct_message_hashes: Vec<CtMessageHash> =
                cts.iter().map(|ct| ct.message_hash).collect();
            self.signer.sign_batch(&ct_message_hashes)?
        };
        debug!("Signed batch of {} ciphertexts", cts.len());

        Ok(VerifiedBatch { cts, signature, recid })
    }

    /// The byte string the ZK proof is bound to:
    /// `security_zone (1) || account_addr || chain_id (32, big-endian) || contract_addr`.
    ///
    /// The consuming contract is part of the proof, not only of the signed
    /// message, so a proof verifies for exactly the (account, chain, contract)
    /// tuple its author named. The SDK builds the same bytes.
    pub fn reconstruct_metadata(
        account_addr: &[u8],
        security_zone: u8,
        chain_id: u32,
        contract_addr: &[u8],
    ) -> Vec<u8> {
        trace!(
            "Reconstructing metadata for account {:?} with security zone {}, chain id {} and \
             contract {:?}",
            account_addr,
            security_zone,
            chain_id,
            contract_addr
        );

        let mut chain_id_bytes = [0u8; 32];
        chain_id_bytes[28..].copy_from_slice(&chain_id.to_be_bytes());

        let mut metadata_bytes =
            Vec::with_capacity(1 + account_addr.len() + chain_id_bytes.len() + contract_addr.len());
        metadata_bytes.push(security_zone);
        metadata_bytes.extend_from_slice(account_addr);
        metadata_bytes.extend_from_slice(&chain_id_bytes);
        metadata_bytes.extend_from_slice(contract_addr);
        metadata_bytes
    }

    pub fn get_signer_evm_address(&self) -> EvmAddress {
        (&self.signer).into()
    }
}

/// The bits a value counts for, as the SDK counts them: 1 for a bool, N for an
/// N-bit integer. `None` for a kind with no fixed width.
fn value_bits(kind: FheTypes) -> Option<u32> {
    if kind == FheTypes::Bool {
        return Some(1);
    }
    // tfhe has no public width for a kind. Every integer variant is named for
    // its width: Uint160, Int64.
    let name = format!("{kind:?}");
    name.strip_prefix("Uint").or_else(|| name.strip_prefix("Int"))?.parse().ok()
}

#[cfg(feature = "mock-keys")]
use tfhe::shortint::{
    parameters::{CompactPublicKeyEncryptionParameters, ShortintKeySwitchingParameters},
    ClassicPBSParameters,
};

#[cfg(feature = "mock-keys")]
impl Verifier {
    pub const PARAMS: ClassicPBSParameters =
        tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M64;
    pub const CPK_PARAMS: CompactPublicKeyEncryptionParameters = tfhe::shortint::parameters::v0_11::compact_public_key_only::p_fail_2_minus_64::ks_pbs::V0_11_PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M64;
    pub const CASTING_PARAMS: ShortintKeySwitchingParameters = tfhe::shortint::parameters::v0_11::key_switching::p_fail_2_minus_64::ks_pbs::V0_11_PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M64;
}

#[cfg(test)]
mod tests {
    use std::num::NonZero;

    use k256::ecdsa::hazmat::DigestPrimitive;
    use k256::sha2::Digest;
    use k256::Secp256k1;
    use rand::RngCore;
    use sha3::Keccak256;
    use signature::hazmat::PrehashVerifier;
    use tfhe::integer::ciphertext::DataKind;
    use tfhe::shortint::ciphertext::{CompactCiphertextList, Degree};
    use tfhe::shortint::parameters::{
        CarryModulus, CompactCiphertextListExpansionKind, MessageModulus,
    };
    use tfhe::shortint::PBSOrder;
    use tfhe::zk::{CompactPkeProof, ZkComputeLoad};
    use tfhe::{
        set_server_key, CompactCiphertextListBuilder, CompactPublicKey, CompressedFheUint64,
        FheTypes, ServerKey, Tag,
    };

    use super::*;

    #[test]
    fn test_reconstruct_metadata() {
        let account_addr = "0xfff123";
        let account_addr_bytes =
            hex::decode(account_addr.strip_prefix("0x").unwrap_or(account_addr)).unwrap();
        let contract_addr_bytes = hex::decode("00000000000000000000000000000000000000aa").unwrap();
        let security_zone = 0u8;
        let chain_id = 11155111u32;
        let mut chain_id_bytes = [0u8; 32]; // Initialize 256-bit array
        chain_id_bytes[28..].copy_from_slice(&chain_id.to_be_bytes()); // Place 11155111 in last 4 bytes
        let mut metadata = Vec::new();
        metadata.push(security_zone);
        metadata.extend_from_slice(&account_addr_bytes);
        metadata.extend_from_slice(&chain_id_bytes);
        metadata.extend_from_slice(&contract_addr_bytes);
        assert_eq!(
            Verifier::reconstruct_metadata(
                &account_addr_bytes,
                security_zone,
                chain_id,
                &contract_addr_bytes
            ),
            metadata
        );
    }

    /// The proof commits to the consuming contract. The same proof verifies for
    /// the contract its metadata names and for no other.
    #[test]
    fn proof_verifies_only_for_the_contract_in_its_metadata() {
        let (crs, server_key, public_key) = setup_tfhers();
        let account_addr = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8";
        let account_addr_bytes = hex::decode(&account_addr[2..]).unwrap();
        let (security_zone, chain_id) = (0u8, 420105u32);
        let bound_to = "0x00000000000000000000000000000000000000aa";
        let other = "0x00000000000000000000000000000000000000ee";
        let metadata = Verifier::reconstruct_metadata(
            &account_addr_bytes,
            security_zone,
            chain_id,
            &hex::decode(&bound_to[2..]).unwrap(),
        );
        let proven = create_proven_list(&public_key, &crs, &metadata);
        let proof_bytes = rust_common::safe_serde::serialize(&proven).unwrap();

        set_server_key(server_key);
        let verifier =
            Verifier::new(crs.clone(), public_key.clone(), Signer::from_bytes(&[1u8; 32]).unwrap());

        let same_proof = || rust_common::safe_serde::deserialize(&proof_bytes).unwrap();
        assert!(verifier
            .verify_and_sign_batch(same_proof(), account_addr, security_zone, chain_id, bound_to)
            .is_ok());
        assert!(matches!(
            verifier.verify_and_sign_batch(
                same_proof(),
                account_addr,
                security_zone,
                chain_id,
                other
            ),
            Err(VerifierError::ProofVerificationError(_))
        ));
    }

    /// `contract_addr` must decode to exactly 20 bytes. An empty address would
    /// reproduce the previous metadata layout, and a short or long one is not an
    /// EVM address, so both are refused before the proof is checked.
    #[test]
    fn contract_addr_must_be_20_bytes() {
        let (crs, server_key, public_key) = setup_tfhers();
        let account_addr = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8";
        let account_addr_bytes = hex::decode(&account_addr[2..]).unwrap();
        let (security_zone, chain_id) = (0u8, 420105u32);

        // A proof over the previous layout: with an empty contract the
        // reconstructed metadata would match it.
        let legacy_metadata =
            Verifier::reconstruct_metadata(&account_addr_bytes, security_zone, chain_id, &[]);
        let proven = create_proven_list(&public_key, &crs, &legacy_metadata);
        let proof_bytes = rust_common::safe_serde::serialize(&proven).unwrap();

        set_server_key(server_key);
        let verifier =
            Verifier::new(crs.clone(), public_key.clone(), Signer::from_bytes(&[1u8; 32]).unwrap());
        for bad in
            ["", "0x", "0xaa", &format!("0x{}", "aa".repeat(19)), &format!("0x{}", "aa".repeat(21))]
        {
            let same_proof = rust_common::safe_serde::deserialize(&proof_bytes).unwrap();
            assert!(
                matches!(
                    verifier.verify_and_sign_batch(
                        same_proof,
                        account_addr,
                        security_zone,
                        chain_id,
                        bad
                    ),
                    Err(VerifierError::InvalidInput(_))
                ),
                "accepted contract address {bad:?}"
            );
        }
    }

    /// A proof built over the previous metadata layout (no contract) does not
    /// verify: there is no contract-less path.
    #[test]
    fn proof_without_contract_in_metadata_is_rejected() {
        let (crs, server_key, public_key) = setup_tfhers();
        let account_addr = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8";
        let account_addr_bytes = hex::decode(&account_addr[2..]).unwrap();
        let (security_zone, chain_id) = (0u8, 420105u32);
        let contract = "0x00000000000000000000000000000000000000aa";

        let mut legacy_metadata = vec![security_zone];
        legacy_metadata.extend_from_slice(&account_addr_bytes);
        let mut chain_id_bytes = [0u8; 32];
        chain_id_bytes[28..].copy_from_slice(&chain_id.to_be_bytes());
        legacy_metadata.extend_from_slice(&chain_id_bytes);
        let proven = create_proven_list(&public_key, &crs, &legacy_metadata);

        set_server_key(server_key);
        let verifier =
            Verifier::new(crs.clone(), public_key.clone(), Signer::from_bytes(&[1u8; 32]).unwrap());
        let err = verifier
            .verify_and_sign_batch(proven, account_addr, security_zone, chain_id, contract)
            .err()
            .expect("a contract-less proof must not verify");
        assert!(matches!(err, VerifierError::ProofVerificationError(_)));
        // Every dApp on an older SDK sees this error during the cutover, so it
        // says what is missing and what to do.
        let message = err.to_string();
        assert!(message.contains("contract_address"), "no hint in: {message}");
        assert!(message.contains("@cofhe/sdk"), "no upgrade hint in: {message}");
    }

    #[test]
    fn test_verify_and_sign_batch() {
        let (crs, server_key, public_key) = setup_tfhers();

        let account_addr = "0xfff123";
        let account_addr_bytes =
            hex::decode(account_addr.strip_prefix("0x").unwrap_or(account_addr)).unwrap();
        let contract_addr = "0x00000000000000000000000000000000000000aa";
        let contract_addr_bytes =
            hex::decode(contract_addr.strip_prefix("0x").unwrap_or(contract_addr)).unwrap();
        let security_zone = 0u8;
        let chain_id = 11155111u32;
        let metadata = Verifier::reconstruct_metadata(
            &account_addr_bytes,
            security_zone,
            chain_id,
            &contract_addr_bytes,
        );

        let proven_batch = create_proven_list(&public_key, &crs, &metadata);

        set_server_key(server_key);
        let signer = Signer::from_bytes(&[1u8; 32]).unwrap();
        let verifier = crate::verifier::Verifier::new(crs.clone(), public_key.clone(), signer);
        let verifying_key = verifier.signer.signing_key().verifying_key();

        let batch = verifier
            .verify_and_sign_batch(
                proven_batch,
                account_addr,
                security_zone,
                chain_id,
                contract_addr,
            )
            .unwrap();
        assert_eq!(batch.cts.len(), 2);

        // The ciphertexts really did expand, and each carries the message hash the
        // batch digest was folded from.
        let ct_0 = &batch.cts[0].ct_bytes;
        let _fhe_u64: CompressedFheUint64 = rust_common::safe_serde::deserialize(ct_0.as_slice())
            .expect("failed to safe_deserialize CT");
        assert_eq!(batch.cts[0].ct_type, FheTypes::Uint64);

        for ct in &batch.cts {
            let ct_hash: [u8; 32] = Keccak256::digest(&ct.ct_bytes).into();
            let expected = create_message_to_sign(
                &ct_hash,
                ct.ct_type as u8,
                security_zone,
                &account_addr_bytes,
                chain_id,
                &contract_addr_bytes,
            );
            assert_eq!(
                ct.message_hash, expected,
                "message_hash on the ct must be the independently reconstructed hash"
            );
        }

        // Reconstruct the batch digest: keccak256(hash_0 || hash_1 || ...),
        // where each hash_i is the per-ciphertext message hash — contract included.
        let batch_hash = create_batch_hash(
            &batch.cts,
            security_zone,
            &account_addr_bytes,
            chain_id,
            &contract_addr_bytes,
        );

        // The single signature verifies against the batch digest.
        assert!(verifying_key.verify_prehash(&batch_hash, &batch.signature).is_ok());

        // The contract binding reaches the batch digest: rebuilding it for a
        // different consuming contract yields a digest the batch signature does
        // not cover, so a verified batch cannot be replayed into another contract.
        let other_contract = hex::decode("00000000000000000000000000000000000000bb").unwrap();
        let bound_elsewhere = create_batch_hash(
            &batch.cts,
            security_zone,
            &account_addr_bytes,
            chain_id,
            &other_contract,
        );
        assert_ne!(bound_elsewhere, batch_hash);
        assert!(verifying_key.verify_prehash(&bound_elsewhere, &batch.signature).is_err());

        // Also verify "EVM style"
        let recovered_key = k256::ecdsa::VerifyingKey::recover_from_prehash(
            &batch_hash,
            &batch.signature,
            batch.recid,
        )
        .unwrap();
        assert_eq!(recovered_key, *verifying_key);

        // Tampering with the batch digest breaks verification.
        let mut tampered = batch_hash;
        tampered[0] ^= 1; // flip a bit
        assert!(verifying_key.verify_prehash(&tampered, &batch.signature).is_err());
        // Also verify "EVM style"
        let recovered_key = k256::ecdsa::VerifyingKey::recover_from_digest(
            <Secp256k1 as DigestPrimitive>::Digest::new_with_prefix(&tampered),
            &batch.signature,
            batch.recid,
        )
        .unwrap();
        assert_ne!(recovered_key, *verifying_key);
    }

    const LIST_METADATA: &[u8] = b"metadata";

    /// The plain serde layout of a `ProvenCompactCiphertextList`. The tests use
    /// it to set fields the tfhe builder does not expose.
    #[derive(serde::Serialize, serde::Deserialize)]
    struct ListLayout {
        proved_lists: Vec<(CompactCiphertextList, CompactPkeProof)>,
        info: Vec<DataKind>,
        tag: Tag,
    }

    /// `list` after `change` edits its layout, as the bytes a caller sends.
    fn with_layout(
        list: &ProvenCompactCiphertextList,
        change: impl FnOnce(&mut ListLayout),
    ) -> Vec<u8> {
        let mut layout: ListLayout =
            bincode::deserialize(&bincode::serialize(list).unwrap()).unwrap();
        change(&mut layout);
        let changed: ProvenCompactCiphertextList =
            bincode::deserialize(&bincode::serialize(&layout).unwrap()).unwrap();
        rust_common::safe_serde::serialize(&changed).unwrap()
    }

    fn no_casting(layout: &mut ListLayout) {
        for (blocks, _proof) in &mut layout.proved_lists {
            blocks.expansion_kind =
                CompactCiphertextListExpansionKind::NoCasting(PBSOrder::KeyswitchBootstrap);
        }
    }

    fn message_only_degree(layout: &mut ListLayout) {
        for (blocks, _proof) in &mut layout.proved_lists {
            blocks.degree = Degree::new(blocks.message_modulus.0 - 1);
        }
    }

    /// Fields a caller can set freely.
    #[test]
    fn read_list_rejects_a_list_that_does_not_match_the_network_parameters() {
        let (crs, _server_key, public_key) = setup_tfhers();
        let verifier =
            Verifier::new(crs.clone(), public_key.clone(), Signer::from_bytes(&[1u8; 32]).unwrap());
        let valid = create_proven_list(&public_key, &crs, LIST_METADATA);
        assert!(verifier.read_list(&rust_common::safe_serde::serialize(&valid).unwrap()).is_ok());

        let changes: [(&str, fn(&mut ListLayout)); 8] = [
            ("expansion kind", no_casting),
            ("degree", message_only_degree),
            ("expansion kind and degree", |layout| {
                no_casting(layout);
                message_only_degree(layout);
            }),
            ("message modulus", |layout| {
                layout.proved_lists[0].0.message_modulus = MessageModulus(2)
            }),
            ("carry modulus", |layout| layout.proved_lists[0].0.carry_modulus = CarryModulus(2)),
            ("one more kind", |layout| layout.info.push(DataKind::Boolean)),
            ("one large kind", |layout| {
                layout.info = vec![DataKind::Unsigned(NonZero::new(usize::MAX / 2).unwrap())]
            }),
            ("two largest kinds", |layout| {
                layout.info = vec![DataKind::Unsigned(NonZero::<usize>::MAX); 2]
            }),
        ];

        for (field, change) in changes {
            let bytes = with_layout(&valid, change);

            let unchecked: ProvenCompactCiphertextList =
                rust_common::safe_serde::deserialize(&bytes).unwrap();
            assert!(unchecked.verify(&crs, &public_key, LIST_METADATA).is_valid(), "{field}");

            let refusal = verifier.read_list(&bytes).err().unwrap_or_else(|| panic!("{field}"));
            assert!(
                refusal.starts_with("failed to deserialize packed list: safe_deserialize failed:"),
                "{field}: {refusal}"
            );
        }
    }

    #[test]
    fn read_list_rejects_trailing_bytes() {
        let (crs, _server_key, public_key) = setup_tfhers();
        let verifier =
            Verifier::new(crs.clone(), public_key.clone(), Signer::from_bytes(&[1u8; 32]).unwrap());
        let list = create_proven_list(&public_key, &crs, LIST_METADATA);
        let mut bytes = rust_common::safe_serde::serialize(&list).unwrap();
        bytes.push(0);

        assert_eq!(
            verifier.read_list(&bytes).err(),
            Some("packed list has trailing bytes".to_string())
        );
    }

    /// What `read_list` answers for the values `push` adds, proved and
    /// serialized as the SDK sends them.
    fn read_list_of(
        push: impl FnOnce(&mut CompactCiphertextListBuilder),
    ) -> std::result::Result<ProvenCompactCiphertextList, String> {
        let (crs, _server_key, public_key) = setup_tfhers();
        let verifier =
            Verifier::new(crs.clone(), public_key.clone(), Signer::from_bytes(&[1u8; 32]).unwrap());
        let mut builder = ProvenCompactCiphertextList::builder(&public_key);
        push(&mut builder);
        let list =
            builder.build_with_proof_packed(&crs, LIST_METADATA, ZkComputeLoad::Verify).unwrap();

        verifier.read_list(&rust_common::safe_serde::serialize(&list).unwrap())
    }

    /// 2048 bits, half of them in signed values.
    fn push_full_batch(builder: &mut CompactCiphertextListBuilder) {
        for _ in 0..8 {
            builder.push(1u128);
        }
        for _ in 0..16 {
            builder.push(-1i64);
        }
    }

    #[test]
    fn read_list_rejects_a_tag_the_public_key_does_not_have() {
        let (crs, _server_key, public_key) = setup_tfhers();
        let verifier =
            Verifier::new(crs.clone(), public_key.clone(), Signer::from_bytes(&[1u8; 32]).unwrap());
        let valid = create_proven_list(&public_key, &crs, LIST_METADATA);

        let bytes = with_layout(&valid, |layout| layout.tag.set_data(b"another tag"));

        assert_eq!(
            verifier.read_list(&bytes).err(),
            Some("packed list tag does not match the public key".to_string())
        );
    }

    #[test]
    fn read_list_rejects_an_empty_list() {
        assert_eq!(read_list_of(|_| {}).err(), Some("packed list is empty".to_string()));
    }

    #[test]
    fn read_list_accepts_a_batch_of_exactly_the_sdk_bit_limit() {
        assert!(read_list_of(push_full_batch).is_ok());
    }

    #[test]
    fn read_list_rejects_a_batch_one_bit_over_the_sdk_limit() {
        let one_over = read_list_of(|builder| {
            push_full_batch(builder);
            builder.push(true);
        });

        assert_eq!(one_over.err(), Some("packed list holds 2049 bits, more than 2048".to_string()));
    }

    fn setup_tfhers() -> (CompactPkeCrs, ServerKey, CompactPublicKey) {
        let params = tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M64;
        let cpk_params = tfhe::shortint::parameters::v0_11::compact_public_key_only::p_fail_2_minus_64::ks_pbs::V0_11_PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M64;
        let casting_params = tfhe::shortint::parameters::v0_11::key_switching::p_fail_2_minus_64::ks_pbs::V0_11_PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M64;

        let config = tfhe::ConfigBuilder::with_custom_parameters(params)
            .use_dedicated_compact_public_key_parameters((cpk_params, casting_params))
            .build();

        let crs = CompactPkeCrs::from_config(config, 64).unwrap();
        let client_key = tfhe::ClientKey::generate(config);
        let server_key = tfhe::ServerKey::new(&client_key);
        let public_key = tfhe::CompactPublicKey::try_new(&client_key).unwrap();

        (crs, server_key, public_key)
    }

    fn create_proven_list(
        public_key: &CompactPublicKey,
        crs: &CompactPkeCrs,
        metadata: &[u8],
    ) -> ProvenCompactCiphertextList {
        let mut rng = rand::thread_rng();
        let clear_a = rng.next_u64();
        let clear_b = rng.next_u64();

        tfhe::ProvenCompactCiphertextList::builder(public_key)
            .push(clear_a)
            .push(clear_b)
            .build_with_proof_packed(crs, &metadata, ZkComputeLoad::Verify)
            .unwrap()
    }

    fn create_message_to_sign(
        ct_hash: &[u8],
        ct_type: u8,
        security_zone: u8,
        account_addr: &[u8],
        chain_id: u32,
        contract_addr: &[u8],
    ) -> [u8; 32] {
        let mut chain_id_bytes = [0u8; 32]; // Initialize 256-bit array
        chain_id_bytes[28..].copy_from_slice(&chain_id.to_be_bytes()); // Place 11155111 in last 4 bytes

        let mut hasher = Keccak256::new();
        hasher.update(ct_hash);
        hasher.update([ct_type]);
        hasher.update([security_zone]);
        hasher.update(account_addr);
        hasher.update(chain_id_bytes);
        hasher.update(contract_addr);
        hasher.finalize().into()
    }

    /// Reconstruct the batch digest the way a consumer would:
    /// keccak256(hash_0 || hash_1 || ... || hash_n), where each hash_i is the
    /// per-ciphertext message hash over
    /// (ct_hash, ct_type, sz, acc_addr, chain_id, contract_addr).
    fn create_batch_hash(
        cts: &[VerifiedCt],
        security_zone: u8,
        account_addr: &[u8],
        chain_id: u32,
        contract_addr: &[u8],
    ) -> [u8; 32] {
        let mut hasher = Keccak256::new();
        for ct in cts {
            let ct_hash: [u8; 32] = Keccak256::digest(&ct.ct_bytes).into();
            let message_hash = create_message_to_sign(
                &ct_hash,
                ct.ct_type as u8,
                security_zone,
                account_addr,
                chain_id,
                contract_addr,
            );
            hasher.update(message_hash);
        }
        hasher.finalize().into()
    }
}
