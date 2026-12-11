use crate::core::domain::{Event, SCHEMA_VERSION_V1};
use crate::core::ports::Hasher;
use crate::error::ArlogError;

pub const HASH_DOMAIN_V1: &[u8] = b"arlog-event-v1\0";
pub const BLAKE3_HEX_LEN: usize = 64;

#[derive(Debug, Default, Clone, Copy)]
pub struct Blake3Hasher;

impl Blake3Hasher {
    fn compute_digest(&self, event: &Event) -> Result<blake3::Hash, ArlogError> {
        if event.schema_version != SCHEMA_VERSION_V1 {
            return Err(ArlogError::UnsupportedSchemaVersion {
                found: event.schema_version,
                expected: SCHEMA_VERSION_V1,
            });
        }

        let mut hasher = blake3::Hasher::new();
        hasher.update(HASH_DOMAIN_V1);
        hasher.update(&event.schema_version.to_le_bytes());
        hasher.update(&event.seq.to_le_bytes());
        feed_len_prefixed(&mut hasher, event.id.as_bytes());
        feed_len_prefixed(&mut hasher, event.ts.as_bytes());
        feed_len_prefixed(&mut hasher, event.session.as_bytes());
        feed_len_prefixed(&mut hasher, event.branch.as_bytes());
        feed_len_prefixed(&mut hasher, event.actor.as_bytes());
        feed_len_prefixed(&mut hasher, event.prev_hash.as_bytes());

        let detail_bytes =
            serde_json::to_vec(&event.detail).map_err(|source| ArlogError::Serialization {
                context: "canonical event detail",
                source,
            })?;
        feed_len_prefixed(&mut hasher, &detail_bytes);

        if let Some(model_id) = &event.model_id {
            hasher.update(b"model_id\0");
            feed_len_prefixed(&mut hasher, model_id.as_bytes());
        }
        if let Some(machine_id) = &event.machine_id {
            hasher.update(b"machine_id\0");
            feed_len_prefixed(&mut hasher, machine_id.as_bytes());
        }

        Ok(hasher.finalize())
    }
}

fn feed_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

impl Hasher for Blake3Hasher {
    fn compute_event_hash(&self, event: &Event) -> Result<String, ArlogError> {
        let digest = self.compute_digest(event)?;
        Ok(digest.to_hex().as_str().to_owned())
    }

    fn verify_event_hash(&self, event: &Event) -> Result<bool, ArlogError> {
        if event.schema_version != SCHEMA_VERSION_V1 {
            return Err(ArlogError::UnsupportedSchemaVersion {
                found: event.schema_version,
                expected: SCHEMA_VERSION_V1,
            });
        }

        if event.hash.len() != BLAKE3_HEX_LEN
            || !event
                .hash
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Ok(false);
        }

        let Ok(parsed) = blake3::Hash::from_hex(&event.hash) else {
            return Ok(false);
        };

        let expected = self.compute_digest(event)?;
        Ok(expected == parsed)
    }

    fn compute_bytes_hash(&self, data: &[u8]) -> Option<String> {
        Some(blake3::hash(data).to_hex().as_str().to_owned())
    }
}
