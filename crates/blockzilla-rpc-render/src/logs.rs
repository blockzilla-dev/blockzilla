//! Zero-AST Solana `logMessages` JSON streaming writer from Compact V2 `CompactLogStream`.

use crate::{resolver::RpcKeyResolver, writer::JsonByteWriter};
use blockzilla_compact::{CompactLogStream, LogEvent};
use blockzilla_primitives::{PubkeyResolver, StringTable};
use blockzilla_program_logs::program_logs::{self, ProgramLog};

/// Stream a `CompactLogStream` as a JSON string array (`["..."]` or `null`) directly into `w`,
/// using `log_buf` as a reusable scratch `String` for complex program log variants.
pub fn write_log_messages<R: RpcKeyResolver>(
    w: &mut JsonByteWriter,
    resolver: &mut R,
    logs: Option<&CompactLogStream>,
    log_buf: &mut String,
) -> Result<(), String> {
    let Some(logs) = logs else {
        w.raw(b"null");
        return Ok(());
    };
    if logs.events.is_empty() {
        w.raw(b"[]");
        return Ok(());
    }
    logs.validate_tables()
        .map_err(|e| format!("corrupt CompactLogStream: {e}"))?;
    let mark = w.mark();
    w.raw(b"[");
    let st = &logs.strings;
    let dt = &logs.data;
    let mut raw_b58 = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
    let mut checked_nested_pubkeys = false;

    macro_rules! resolve_pk {
        ($key:expr) => {
            match resolver.resolve_log_pubkey_bytes($key, &mut raw_b58) {
                Ok(pk) => pk,
                Err(()) => {
                    w.rollback(mark);
                    return Err("unresolved pubkey in CompactLogStream".to_string());
                }
            }
        };
    }

    macro_rules! ensure_nested_pubkeys {
        () => {
            if !checked_nested_pubkeys {
                if logs
                    .try_for_each_pubkey(|key| key.resolve(&*resolver).ok_or(()).map(|_| ()))
                    .is_err()
                {
                    w.rollback(mark);
                    return Err("unresolved nested pubkey in CompactLogStream".to_string());
                }
                checked_nested_pubkeys = true;
            }
        };
    }

    for (index, event) in logs.events.iter().enumerate() {
        if index > 0 {
            w.raw(b",");
        }
        match event {
            LogEvent::Invoke { program, depth } => {
                let pk = resolve_pk!(*program);
                let depth = *depth;
                w.with_buf(|buf| {
                    buf.reserve(pk.len() + 24);
                    buf.extend_from_slice(b"\"Program ");
                    buf.extend_from_slice(pk);
                    buf.extend_from_slice(b" invoke [");
                    if depth < 10 {
                        buf.push(b'0' + depth);
                    } else {
                        let mut it = itoa::Buffer::new();
                        buf.extend_from_slice(it.format(depth).as_bytes());
                    }
                    buf.extend_from_slice(b"]\"");
                });
            }
            LogEvent::BpfInvoke { program } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"Call BPF program ");
                w.raw(pk);
                w.raw(b"\"");
            }
            LogEvent::Consumed {
                program,
                used,
                limit,
            } => {
                let pk = resolve_pk!(*program);
                let used = *used;
                let limit = *limit;
                w.with_buf(|buf| {
                    buf.reserve(pk.len() + 64);
                    let mut it = itoa::Buffer::new();
                    buf.extend_from_slice(b"\"Program ");
                    buf.extend_from_slice(pk);
                    buf.extend_from_slice(b" consumed ");
                    buf.extend_from_slice(it.format(used).as_bytes());
                    buf.extend_from_slice(b" of ");
                    buf.extend_from_slice(it.format(limit).as_bytes());
                    buf.extend_from_slice(b" compute units\"");
                });
            }
            LogEvent::BpfConsumed { used, limit } => {
                w.raw(b"\"BPF program consumed ");
                w.u64(u64::from(*used));
                w.raw(b" of ");
                w.u64(u64::from(*limit));
                w.raw(b" units\"");
            }
            LogEvent::Success { program } => {
                let pk = resolve_pk!(*program);
                w.with_buf(|buf| {
                    buf.reserve(pk.len() + 20);
                    buf.extend_from_slice(b"\"Program ");
                    buf.extend_from_slice(pk);
                    buf.extend_from_slice(b" success\"");
                });
            }
            LogEvent::BpfSuccess { program } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"BPF program ");
                w.raw(pk);
                w.raw(b" success\"");
            }
            LogEvent::Failure { program, reason } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"Program ");
                w.raw(pk);
                w.raw(b" failed: ");
                w.write_json_escaped_inner(st.resolve(*reason));
                w.raw(b"\"");
            }
            LogEvent::BpfFailure { program, reason } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"BPF program ");
                w.raw(pk);
                w.raw(b" failed ");
                w.write_json_escaped_inner(st.resolve(*reason));
                w.raw(b"\"");
            }
            LogEvent::FailureCustomProgramError { program, code } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"Program ");
                w.raw(pk);
                w.raw(b" failed: custom program error: 0x");
                w.hex_u32(*code);
                w.raw(b"\"");
            }
            LogEvent::BpfFailureCustomProgramError { program, code } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"BPF program ");
                w.raw(pk);
                w.raw(b" failed custom program error: 0x");
                w.hex_u32(*code);
                w.raw(b"\"");
            }
            LogEvent::FailureInvalidAccountData { program } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"Program ");
                w.raw(pk);
                w.raw(b" failed: invalid account data for instruction\"");
            }
            LogEvent::BpfFailureInvalidAccountData { program } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"BPF program ");
                w.raw(pk);
                w.raw(b" failed invalid account data for instruction\"");
            }
            LogEvent::FailureInvalidProgramArgument { program } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"Program ");
                w.raw(pk);
                w.raw(b" failed: invalid program argument\"");
            }
            LogEvent::BpfFailureInvalidProgramArgument { program } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"BPF program ");
                w.raw(pk);
                w.raw(b" failed invalid program argument\"");
            }
            LogEvent::FailedToComplete { reason } => {
                w.raw(b"\"Program failed to complete: ");
                w.write_json_escaped_inner(st.resolve(*reason));
                w.raw(b"\"");
            }
            LogEvent::LogTruncated => w.raw(br#""Log truncated""#),
            LogEvent::StakeMergingAccounts => w.raw(br#""Merging stake accounts""#),
            LogEvent::LoaderUpgradedProgram { program } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"Upgraded program ");
                w.raw(pk);
                w.raw(b"\"");
            }
            LogEvent::LoaderFinalizedAccount { account } => {
                let pk = resolve_pk!(*account);
                w.raw(b"\"Finalized account ");
                w.raw(pk);
                w.raw(b"\"");
            }
            LogEvent::ProgramLog(log) => match log {
                ProgramLog::Empty => w.raw(br#""Program log:""#),
                ProgramLog::Token(t) => {
                    let s = t.as_str();
                    if s.is_empty() {
                        w.raw(br#""Program log:""#);
                    } else {
                        w.raw(b"\"Program log: ");
                        w.write_json_escaped_inner(s);
                        w.raw(b"\"");
                    }
                }
                ProgramLog::Ata(t) => {
                    let s = t.as_str();
                    if s.is_empty() {
                        w.raw(br#""Program log:""#);
                    } else {
                        w.raw(b"\"Program log: ");
                        w.write_json_escaped_inner(s);
                        w.raw(b"\"");
                    }
                }
                ProgramLog::AnchorInstruction { name } => {
                    w.raw(b"\"Program log: Instruction: ");
                    w.write_json_escaped_inner(st.resolve(*name));
                    w.raw(b"\"");
                }
                ProgramLog::Unknown(id) => {
                    let s = st.resolve(*id);
                    if s.is_empty() {
                        w.raw(br#""Program log:""#);
                    } else {
                        w.raw(b"\"Program log: ");
                        w.write_json_escaped_inner(s);
                        w.raw(b"\"");
                    }
                }
                other => {
                    ensure_nested_pubkeys!();
                    log_buf.clear();
                    write_program_log_with_resolver(other, &*resolver, st, log_buf);
                    if log_buf.is_empty() {
                        w.raw(br#""Program log:""#);
                    } else {
                        w.raw(b"\"Program log: ");
                        w.write_json_escaped_inner(log_buf);
                        w.raw(b"\"");
                    }
                }
            },
            LogEvent::ProgramLogError { msg } => {
                w.raw(b"\"Program log: Error: ");
                w.write_json_escaped_inner(st.resolve(*msg));
                w.raw(b"\"");
            }
            LogEvent::ProgramIdLog { program, log } => match log {
                ProgramLog::Empty => {
                    let pk = resolve_pk!(*program);
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    w.raw(b" log:\"");
                }
                ProgramLog::Token(t) => {
                    let pk = resolve_pk!(*program);
                    let s = t.as_str();
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    if s.is_empty() {
                        w.raw(b" log:\"");
                    } else {
                        w.raw(b" log: ");
                        w.write_json_escaped_inner(s);
                        w.raw(b"\"");
                    }
                }
                ProgramLog::Ata(t) => {
                    let pk = resolve_pk!(*program);
                    let s = t.as_str();
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    if s.is_empty() {
                        w.raw(b" log:\"");
                    } else {
                        w.raw(b" log: ");
                        w.write_json_escaped_inner(s);
                        w.raw(b"\"");
                    }
                }
                ProgramLog::AnchorInstruction { name } => {
                    let pk = resolve_pk!(*program);
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    w.raw(b" log: Instruction: ");
                    w.write_json_escaped_inner(st.resolve(*name));
                    w.raw(b"\"");
                }
                ProgramLog::Unknown(id) => {
                    let pk = resolve_pk!(*program);
                    let s = st.resolve(*id);
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    if s.is_empty() {
                        w.raw(b" log:\"");
                    } else {
                        w.raw(b" log: ");
                        w.write_json_escaped_inner(s);
                        w.raw(b"\"");
                    }
                }
                other => {
                    ensure_nested_pubkeys!();
                    log_buf.clear();
                    write_program_log_with_resolver(other, &*resolver, st, log_buf);
                    let pk = resolve_pk!(*program);
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    if log_buf.is_empty() {
                        w.raw(b" log:\"");
                    } else {
                        w.raw(b" log: ");
                        w.write_json_escaped_inner(log_buf);
                        w.raw(b"\"");
                    }
                }
            },
            LogEvent::ProgramPlainLog(log) => match log {
                ProgramLog::Empty => w.raw(b"\"\""),
                ProgramLog::Token(t) => w.fast_json_str(t.as_str()),
                ProgramLog::Ata(t) => w.fast_json_str(t.as_str()),
                ProgramLog::AnchorInstruction { name } => {
                    w.raw(b"\"Instruction: ");
                    w.write_json_escaped_inner(st.resolve(*name));
                    w.raw(b"\"");
                }
                ProgramLog::Unknown(id) => w.fast_json_str(st.resolve(*id)),
                other => {
                    ensure_nested_pubkeys!();
                    log_buf.clear();
                    write_program_log_with_resolver(other, &*resolver, st, log_buf);
                    w.fast_json_str(log_buf);
                }
            },
            LogEvent::ProgramAccountNotWritable => w.raw(br#""Program account not writeable""#),
            LogEvent::ProgramNotUpgradeable => w.raw(br#""Program not upgradeable""#),
            LogEvent::ProgramAndProgramDataAccountMismatch => {
                w.raw(br#""Program and ProgramData account mismatch""#)
            }
            LogEvent::ProgramWasExtendedInThisBlockAlready => {
                w.raw(br#""Program was extended in this block already""#)
            }
            LogEvent::CustomProgramError { code } => {
                w.raw(b"\"custom program error: 0x");
                w.hex_u32(*code);
                w.raw(b"\"");
            }
            LogEvent::Return { program, data } => {
                let pk = resolve_pk!(*program);
                w.raw(b"\"Program return: ");
                w.raw(pk);
                w.raw(b" ");
                for (ci, chunk) in dt.chunks(*data).enumerate() {
                    if ci > 0 {
                        w.raw(b" ");
                    }
                    w.base64_bytes(chunk)?;
                }
                w.raw(b"\"");
            }
            LogEvent::Data { data } => {
                w.raw(b"\"Program data: ");
                for (ci, chunk) in dt.chunks(*data).enumerate() {
                    if ci > 0 {
                        w.raw(b" ");
                    }
                    w.base64_bytes(chunk)?;
                }
                w.raw(b"\"");
            }
            LogEvent::Consumption { units } => {
                w.raw(b"\"Program consumption: ");
                w.u64(u64::from(*units));
                w.raw(b" units remaining\"");
            }
            LogEvent::CbRequestUnits { units } => {
                w.raw(b"\"Program ComputeBudget111111111111111111111111111111 request units ");
                w.u64(u64::from(*units));
                w.raw(b"\"");
            }
            LogEvent::ProgramNotDeployed { program } => {
                if let Some(program) = program {
                    let pk = resolve_pk!(*program);
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    w.raw(b" is not deployed\"");
                } else {
                    w.raw(br#""Program is not deployed""#);
                }
            }
            LogEvent::ProgramNotCached { program } => {
                if let Some(program) = program {
                    let pk = resolve_pk!(*program);
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    w.raw(b" is not cached\"");
                } else {
                    w.raw(br#""Program is not cached""#);
                }
            }
            LogEvent::UnknownProgram { program } => {
                w.raw(b"\"Unknown program ");
                w.write_json_escaped_inner(st.resolve(*program));
                w.raw(b"\"");
            }
            LogEvent::UnknownAccount { account } => {
                w.raw(b"\"Instruction references an unknown account ");
                w.write_json_escaped_inner(st.resolve(*account));
                w.raw(b"\"");
            }
            LogEvent::VerifyEd25519 => w.raw(br#""VerifyEd25519""#),
            LogEvent::VerifySecp256k1 => w.raw(br#""VerifySecp256k1""#),
            LogEvent::RuntimeWritablePrivilegeEscalated { account } => {
                let pk = resolve_pk!(*account);
                w.raw(b"\"");
                w.raw(pk);
                w.raw(b"'s writable privilege escalated\"");
            }
            LogEvent::RuntimeSignerPrivilegeEscalated { account } => {
                let pk = resolve_pk!(*account);
                w.raw(b"\"");
                w.raw(pk);
                w.raw(b"'s signer privilege escalated\"");
            }
            LogEvent::RuntimeAccountOwnerBalanceVerificationFailed { account } => {
                let pk = resolve_pk!(*account);
                w.raw(b"\"failed to verify account ");
                w.raw(pk);
                w.raw(b" instruction spent from the balance of an account it does not own\"");
            }
            LogEvent::CloseContextState => w.raw(br#""CloseContextState""#),
            LogEvent::Plain { text } | LogEvent::Unparsed { text } => {
                w.fast_json_str(st.resolve(*text));
            }
            LogEvent::ProgramIdMismatch => w.raw(br#""Program id mismatch""#),
            LogEvent::System(system_log) => {
                ensure_nested_pubkeys!();
                log_buf.clear();
                system_log.write_to(st, &*resolver, log_buf);
                w.fast_json_str(log_buf);
            }
        }
        // Archived logs already carry the exact runtime `Log truncated` marker.
    }
    w.raw(b"]");
    Ok(())
}

pub fn write_program_log_with_resolver<R: PubkeyResolver + ?Sized>(
    log: &ProgramLog,
    resolver: &R,
    strings: &StringTable,
    out: &mut String,
) {
    use std::fmt::Write as _;

    if let ProgramLog::Memo(
        blockzilla_program_logs::program_logs::memo::MemoLog::MemoLenAndDebug { len, memo },
    ) = log
    {
        let memo = strings.resolve(*memo);
        out.push_str("Memo (len ");
        out.push_str(strings.resolve(*len));
        out.push_str("): ");
        if memo.starts_with('"') && memo.ends_with('"') {
            out.push_str(memo);
        } else {
            let _ = write!(out, "{memo:?}");
        }
        return;
    }
    program_logs::write_program_log(log, resolver, strings, out);
}
