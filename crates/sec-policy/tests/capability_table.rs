//! Table-driven: every (profile, operation) pair of `sec_protocol::capability::all_rows()`.

mod common;

use common::*;
use sec_policy::{Command, ExecutionPlan, validate};
use sec_protocol::ErrorCode;
use sec_protocol::capability::all_rows;
use sec_protocol::profile::{Operation, Profile};
use sec_protocol::wire::CollectionStatus;

fn fixture(profile: Profile, op: Operation, status: CollectionStatus) -> Fx {
    // A genesis session needs a genesis head.
    fx_with(
        profile,
        status,
        op == Operation::PrivateBulkLoad,
        Vec::new(),
    )
}

#[test]
fn every_pair_is_decided_by_the_capability_table() {
    let rows = all_rows();
    assert_eq!(rows.len(), Profile::ALL.len() * Operation::ALL.len());
    let mut supported = 0;
    for row in rows {
        let f = fixture(row.profile, row.operation, CollectionStatus::Active);
        let cmd = f.command(row.operation);
        assert_eq!(
            cmd.operation(),
            row.operation,
            "fixture maps {:?}",
            row.operation
        );
        let result = validate(&f.principal, cmd, f.ctx_for(row.operation), &f.cfg);
        if row.support.is_supported() {
            supported += 1;
            let plan = result.unwrap_or_else(|e| {
                panic!(
                    "{:?}/{:?} should be accepted: {e}",
                    row.profile, row.operation
                )
            });
            assert_eq!(plan.operation(), row.operation);
        } else {
            let err = result.expect_err("unsupported pair accepted");
            assert_eq!(
                err.code,
                ErrorCode::UnsupportedCapability,
                "{:?}/{:?}: {err}",
                row.profile,
                row.operation
            );
        }
    }
    assert!(supported > 0);
}

/// Unsupported pairs are rejected before permissions, request tenant, collection status and
/// the body are looked at.
#[test]
fn unsupported_is_reported_before_anything_else() {
    let nobody = principal_with(&[]);
    for row in all_rows().into_iter().filter(|r| !r.support.is_supported()) {
        for status in [
            CollectionStatus::Active,
            CollectionStatus::Frozen,
            CollectionStatus::RecoveryRequired,
        ] {
            let f = fixture(row.profile, row.operation, status);
            // No permissions at all.
            let err = validate(
                &nobody,
                f.command(row.operation),
                f.ctx_for(row.operation),
                &f.cfg,
            )
            .expect_err("unsupported pair accepted");
            assert_eq!(
                err.code,
                ErrorCode::UnsupportedCapability,
                "{row:?} {status:?}"
            );
            // Malformed body (wrong tenant, broken binding) is not inspected either.
            let cmd = corrupt(f.command(row.operation));
            let err = validate(&f.principal, cmd, f.ctx_for(row.operation), &f.cfg)
                .expect_err("unsupported pair accepted");
            assert_eq!(
                err.code,
                ErrorCode::UnsupportedCapability,
                "{row:?} {status:?}"
            );
        }
    }
}

/// Damage the request body in a way that would fail later checks.
fn corrupt(cmd: Command) -> Command {
    match cmd {
        Command::WriteRecords {
            collection_id,
            mut request,
        } => {
            request.meta.tenant_id = other_tenant();
            request.meta.policy_digest = d(0);
            request.records.clear();
            Command::WriteRecords {
                collection_id,
                request,
            }
        }
        Command::DeleteRecords {
            collection_id,
            mut request,
        } => {
            request.meta.tenant_id = other_tenant();
            request.ids.clear();
            Command::DeleteRecords {
                collection_id,
                request,
            }
        }
        Command::GetRecords {
            collection_id,
            mut request,
        } => {
            request.tenant_id = other_tenant();
            request.ids.clear();
            Command::GetRecords {
                collection_id,
                request,
            }
        }
        Command::Search {
            collection_id,
            mut request,
        } => {
            request.tenant_id = other_tenant();
            request.limit = 0;
            Command::Search {
                collection_id,
                request,
            }
        }
        Command::PrivateOpenSession {
            collection_id,
            mut request,
        } => {
            request.tenant_id = other_tenant();
            request.ttl_ms = 0;
            Command::PrivateOpenSession {
                collection_id,
                request,
            }
        }
        Command::PrivateRead {
            collection_id,
            session_id,
            mut request,
        } => {
            request.tenant_id = other_tenant();
            request.leaves.clear();
            Command::PrivateRead {
                collection_id,
                session_id,
                request,
            }
        }
        Command::PrivateCommit {
            collection_id,
            session_id,
            mut request,
        } => {
            request.binding.tenant_id = other_tenant();
            request.signature.bytes = vec![0; 64];
            Command::PrivateCommit {
                collection_id,
                session_id,
                request,
            }
        }
        Command::PrivateAbort {
            collection_id,
            session_id,
            mut request,
        } => {
            request.tenant_id = other_tenant();
            Command::PrivateAbort {
                collection_id,
                session_id,
                request,
            }
        }
        other => other,
    }
}

#[test]
fn supported_plans_have_the_expected_shape() {
    let f = fx(Profile::ManagedPayload);
    assert!(matches!(
        f.run(f.command(Operation::WriteRecords)).unwrap(),
        ExecutionPlan::WriteManaged(_)
    ));
    let f = fx(Profile::TrustedCkks);
    assert!(matches!(
        f.run(f.command(Operation::WriteRecords)).unwrap(),
        ExecutionPlan::WriteTrustedCkks(_)
    ));
    let f = fx(Profile::ClientCkksStorage);
    assert!(matches!(
        f.run(f.command(Operation::WriteRecords)).unwrap(),
        ExecutionPlan::WriteClientCkks(_)
    ));
}
