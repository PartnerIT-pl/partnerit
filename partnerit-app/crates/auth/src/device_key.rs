//! The key of this installation's device: an Ed25519 key pair made here and kept, with the device record, in the data
//! directory. The server registers the public half with the first token request that proves it, and takes no login as this
//! device without the proof from then on (`partnerit-server/server/lib/device-keys.ts` describes the rules and checks the
//! same message). The secret half never leaves this file and this process.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::AuthError;
use crate::files::{DataDir, DEVICE_KEY_FILE};
use crate::Secret;

/// The first line of the signed message.
const PROOF_V1: &str = "partnerit-device-proof-v1";

/// What the token request is for; the server derives the same from what the request spends.
#[derive(Clone, Copy)]
pub(crate) enum Purpose {
    Login,
    Delegation,
    Renewal,
}

/// The two form fields of a proof.
pub(crate) struct Proof {
    pub key: String,
    pub signature: String,
}

#[derive(Serialize, Deserialize)]
struct Record {
    /// The device the key was made for. A key is never used for another one, so a new registration gets a new key.
    device_id: String,
    secret: Secret64,
}

/// The 32 secret bytes in base64; no `Debug`, so that they cannot reach a log.
#[derive(Serialize, Deserialize)]
#[serde(transparent)]
struct Secret64(String);

pub(crate) struct DeviceKey {
    device_id: String,
    signing: SigningKey,
}

impl DeviceKey {
    /// The key of `device_id`; made and stored at first use. A file that holds no key of this device is replaced: when
    /// the server knows the lost key it refuses the new one, and the next login registers a new device.
    pub fn load_or_create(dir: &DataDir, device_id: &str) -> Result<DeviceKey, AuthError> {
        let stored = dir.read(DEVICE_KEY_FILE)?.and_then(|text| serde_json::from_str::<Record>(&text).ok()).filter(|r| r.device_id == device_id);
        let bytes = stored.and_then(|r| URL_SAFE_NO_PAD.decode(r.secret.0).ok()).and_then(|raw| <[u8; 32]>::try_from(raw).ok());
        if let Some(bytes) = bytes {
            return Ok(DeviceKey { device_id: device_id.to_string(), signing: SigningKey::from_bytes(&bytes) });
        }
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|_| AuthError::Storage("the system random generator failed".into()))?;
        let record = Record { device_id: device_id.to_string(), secret: Secret64(URL_SAFE_NO_PAD.encode(seed)) };
        dir.write(DEVICE_KEY_FILE, &serde_json::to_string(&record).map_err(|_| AuthError::Storage("device key".into()))?)?;
        Ok(DeviceKey { device_id: device_id.to_string(), signing: SigningKey::from_bytes(&seed) })
    }

    /// The proof for one token request. `spent`: the authorization code, or the refresh token of a renewal, which the
    /// server made at random and takes once; only its hash is signed.
    pub fn prove(&self, purpose: Purpose, server: &str, spent: &Secret) -> Proof {
        let purpose = match purpose {
            Purpose::Login => "login",
            Purpose::Delegation => "delegation",
            Purpose::Renewal => "renewal",
        };
        let hash = URL_SAFE_NO_PAD.encode(Sha256::digest(spent.expose().as_bytes()));
        let message = format!("{PROOF_V1}\n{purpose}\n{}\n{}\n{hash}", server.trim_end_matches('/'), self.device_id);
        Proof { key: URL_SAFE_NO_PAD.encode(self.signing.verifying_key().to_bytes()), signature: URL_SAFE_NO_PAD.encode(self.signing.sign(message.as_bytes()).to_bytes()) }
    }
}
