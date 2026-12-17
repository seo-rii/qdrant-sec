//! Operation status and acknowledgement (spec §11, §15).

use sec_protocol::ids::{CollectionId, RequestId, TenantId};
use sec_protocol::{Digest32, ErrorCode, SecError};

use super::{CommandOutput, Exec};

fn not_found() -> SecError {
    SecError::new(ErrorCode::NotFound, "operation not found")
}

pub(super) async fn get(
    x: &mut Exec<'_>,
    tenant: TenantId,
    collection_id: Option<CollectionId>,
    request_id: RequestId,
) -> Result<CommandOutput, SecError> {
    let Some(collection_id) = collection_id else {
        return Err(SecError::invalid(
            "collection_id is required to look up an operation",
        ));
    };
    let op = x
        .state
        .store
        .get_operation(&tenant, &collection_id, &request_id)
        .await?
        .ok_or_else(not_found)?;
    Ok(CommandOutput::Operation(op.view()))
}

pub(super) async fn ack(
    x: &mut Exec<'_>,
    tenant: TenantId,
    collection_id: CollectionId,
    request_id: RequestId,
    request_digest: Digest32,
    checkpoint: Option<Digest32>,
) -> Result<CommandOutput, SecError> {
    let op = x
        .state
        .store
        .get_operation(&tenant, &collection_id, &request_id)
        .await?
        .ok_or_else(not_found)?;
    if op.request_digest != request_digest {
        return Err(SecError::invalid(
            "request digest does not belong to this request id",
        ));
    }
    let rec = x
        .state
        .store
        .ack_operation(
            &tenant,
            &collection_id,
            &request_digest,
            checkpoint,
            x.now_ms,
        )
        .await?;
    Ok(CommandOutput::Operation(rec.view()))
}
