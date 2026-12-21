//! Ed25519 signature verification and signed-message candidate selection.

use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey};

use super::signed_message_wire::{
    SelectedSignedMessage, SignedMessageCandidates, SignedMessageError,
    select_signed_message_candidate_inner,
};

/// Verify every Ed25519 signature over the same serialized message.
///
/// Signer public key `i` must match signature `i`. The function rejects empty
/// and unequal lists, and it reports the first signature that does not verify.
pub fn verify_ed25519_signatures(
    signed_message: &[u8],
    signer_pubkeys: &[[u8; 32]],
    signatures: &[[u8; 64]],
) -> Result<(), SignedMessageError> {
    if signatures.is_empty() {
        return Err(SignedMessageError::NoSignatures);
    }
    if signer_pubkeys.len() != signatures.len() {
        return Err(SignedMessageError::SignerSignatureCountMismatch {
            signer_pubkeys: signer_pubkeys.len(),
            signatures: signatures.len(),
        });
    }
    verify_ed25519_signatures_from(signed_message, signer_pubkeys, signatures, 0)
}

fn verify_ed25519_signature(signer: &[u8; 32], signature: &[u8; 64], message: &[u8]) -> bool {
    let Ok(verifying_key) = VerifyingKey::from_bytes(signer) else {
        return false;
    };
    let signature = Ed25519Signature::from_bytes(signature);
    verifying_key.verify_strict(message, &signature).is_ok()
}

fn verify_ed25519_signatures_from(
    signed_message: &[u8],
    signer_pubkeys: &[[u8; 32]],
    signatures: &[[u8; 64]],
    first_unverified: usize,
) -> Result<(), SignedMessageError> {
    for (signer_index, (signer, signature)) in signer_pubkeys
        .iter()
        .zip(signatures)
        .enumerate()
        .skip(first_unverified)
    {
        if !verify_ed25519_signature(signer, signature, signed_message) {
            return Err(SignedMessageError::SignatureVerificationFailed { signer_index });
        }
    }
    Ok(())
}

/// Select with the first signer, then verify the remaining signatures.
///
/// The first signature is the candidate oracle because one valid signer is
/// enough to prove the exact signed bytes. After it selects one unique byte
/// form, the remaining signers are checked against those same bytes. Missing,
/// extra, invalid, absent, and non-unique proofs are errors.
pub fn select_signed_message_candidate_ed25519(
    message: &SignedMessageCandidates<'_>,
    max_combinations: usize,
    signatures: &[[u8; 64]],
) -> Result<SelectedSignedMessage, SignedMessageError> {
    let required = usize::from(message.header.num_required_signatures);
    if signatures.len() != required {
        return Err(SignedMessageError::RequiredSignatureCountMismatch {
            required,
            signatures: signatures.len(),
        });
    }
    let first_signature = signatures.first().ok_or(SignedMessageError::NoSignatures)?;
    let signer_pubkeys = message.static_account_keys.get(..required).ok_or(
        SignedMessageError::RequiredSignaturesExceedStaticKeys {
            required: message.header.num_required_signatures,
            static_keys: message.static_account_keys.len(),
        },
    )?;
    let first_signer = signer_pubkeys
        .first()
        .ok_or(SignedMessageError::NoSignatures)?;
    // `verify_ed25519_signature` uses `ed25519_dalek::VerifyingKey::verify_strict`,
    // which rejects weak/small-order public keys, small-order R points, and
    // non-canonical scalars. In the prime-order subgroup, one `(signer, sig)`
    // pair cannot verify two distinct messages without a SHA-512 mod-L
    // collision, so we can stop at the first verified candidate whenever each
    // instruction's candidate byte slices are pairwise distinct.
    let distinct_candidates = message.instructions.iter().all(|ix| {
        ix.data_candidates.len() <= 1
            || ix.data_candidates.iter().enumerate().all(|(i, a)| {
                ix.data_candidates[i + 1..]
                    .iter()
                    .all(|b| a.bytes != b.bytes)
            })
    });
    let selected = select_signed_message_candidate_inner(
        message,
        max_combinations,
        distinct_candidates,
        |signed_message| verify_ed25519_signature(first_signer, first_signature, signed_message),
    )?;
    verify_ed25519_signatures_from(&selected.signed_message, signer_pubkeys, signatures, 1)?;
    Ok(selected)
}


#[cfg(test)]
mod tests {
    use super::*;
    use super::super::signed_message_wire::{
        InstructionDataCandidate, InstructionDataEncoding, SignedInstruction,
        SignedInstructionCandidates, SignedMessage, SignedMessageVersion,
        serialize_signed_message,
    };
    use blockzilla_compact::CompactMessageHeader;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn ed25519_verifier_checks_every_signer() {
        let public_key: [u8; 32] =
            hex_bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .try_into()
                .unwrap();
        let signature: [u8; 64] = hex_bytes(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        .try_into()
        .unwrap();

        assert_eq!(
            verify_ed25519_signatures(b"", &[public_key, public_key], &[signature, signature]),
            Ok(())
        );

        let mut invalid_second = signature;
        invalid_second[0] ^= 1;
        assert_eq!(
            verify_ed25519_signatures(b"", &[public_key, public_key], &[signature, invalid_second],),
            Err(SignedMessageError::SignatureVerificationFailed { signer_index: 1 })
        );
    }

    #[test]
    fn ed25519_candidate_selection_uses_first_then_checks_all() {
        let first = SigningKey::from_bytes(&[1; 32]);
        let second = SigningKey::from_bytes(&[2; 32]);
        let keys = [
            first.verifying_key().to_bytes(),
            second.verifying_key().to_bytes(),
            [9; 32],
        ];
        let choices = [
            InstructionDataCandidate {
                encoding: InstructionDataEncoding::Raw,
                bytes: vec![0xaa].into(),
            },
            InstructionDataCandidate {
                encoding: InstructionDataEncoding::Raw,
                bytes: vec![0xbb].into(),
            },
        ];
        let candidate_instructions = [SignedInstructionCandidates {
            program_id_index: 2,
            accounts: &[0],
            data_candidates: &choices,
        }];
        let message = SignedMessageCandidates {
            version: SignedMessageVersion::Legacy,
            header: CompactMessageHeader {
                num_required_signatures: 2,
                num_readonly_signed_accounts: 1,
                num_readonly_unsigned_accounts: 1,
            },
            static_account_keys: &keys,
            recent_blockhash: [3; 32],
            instructions: &candidate_instructions,
        };
        let selected_instruction = [SignedInstruction {
            program_id_index: 2,
            accounts: &[0],
            data: &[0xbb],
        }];
        let expected = serialize_signed_message(&SignedMessage {
            version: message.version,
            header: message.header,
            static_account_keys: &keys,
            recent_blockhash: message.recent_blockhash,
            instructions: &selected_instruction,
        })
        .unwrap();
        let first_signature = first.sign(&expected).to_bytes();
        let second_signature = second.sign(&expected).to_bytes();

        let selected = select_signed_message_candidate_ed25519(
            &message,
            2,
            &[first_signature, second_signature],
        )
        .unwrap();
        assert_eq!(selected.signed_message, expected);
        assert_eq!(selected.instruction_data, vec![vec![0xbb]]);

        let mut invalid_second = second_signature;
        invalid_second[0] ^= 1;
        assert_eq!(
            select_signed_message_candidate_ed25519(
                &message,
                2,
                &[first_signature, invalid_second],
            ),
            Err(SignedMessageError::SignatureVerificationFailed { signer_index: 1 })
        );
    }

    #[test]
    fn ed25519_verifier_rejects_empty_and_unpaired_proofs() {
        assert_eq!(
            verify_ed25519_signatures(b"message", &[], &[]),
            Err(SignedMessageError::NoSignatures)
        );
        assert_eq!(
            verify_ed25519_signatures(b"message", &[[0; 32]], &[]),
            Err(SignedMessageError::NoSignatures)
        );
        assert_eq!(
            verify_ed25519_signatures(b"message", &[[0; 32]], &[[0; 64], [0; 64]]),
            Err(SignedMessageError::SignerSignatureCountMismatch {
                signer_pubkeys: 1,
                signatures: 2,
            })
        );
    }

    fn hex_bytes(value: &str) -> Vec<u8> {
        value
            .bytes()
            .filter(|byte| !byte.is_ascii_whitespace())
            .collect::<Vec<_>>()
            .chunks_exact(2)
            .map(|pair| {
                let high = (pair[0] as char).to_digit(16).unwrap();
                let low = (pair[1] as char).to_digit(16).unwrap();
                ((high << 4) | low) as u8
            })
            .collect()
    }
}
