// Copyright 2025 Lablup Inc. and Jeongkyu Shin
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! russh [`Signer`](russh::Signer) that signs user authentication through a
//! FIDO security-key provider, following `identity_sign` in `sshconnect2.c`:
//! announce the touch when the key wants user presence, prompt for a PIN
//! once when the provider asks for one, and never block the async runtime
//! while the authenticator waits for the user.
//!
//! A provider failure (device absent, PIN required in `BatchMode`, provider
//! error) skips the identity the way a failed `identity_sign` does in
//! OpenSSH: the signer returns an error, russh abandons that request without
//! sending anything, and the transport stays usable for the next identity.

use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};

use russh::keys::ssh_encoding::Encode as _;
use russh::keys::ssh_key::HashAlg;
use russh::keys::ssh_key::private::KeypairData;
use zeroize::Zeroizing;

use super::login_prompt::show_notice;
use crate::ssh::security_key::internal::SIGN_TIMEOUT;
use crate::ssh::security_key::{
    ProviderSource, SK_FLAG_USER_PRESENCE_REQUIRED, SecurityKeyError, SecurityKeyProvider,
    SkAlgorithm, SkSignRequest, encode_signature, open_provider, resolve_provider_from_env,
};
use crate::utils::ask::{TouchNotice, touch_notice};

/// Everything the provider needs from an `sk-*` private key file.
#[derive(Clone)]
pub(super) struct SecurityKeyIdentity {
    pub(super) algorithm: SkAlgorithm,
    application: String,
    key_handle: Zeroizing<Vec<u8>>,
    flags: u8,
    fingerprint: String,
    pub(super) path: PathBuf,
}

/// The key handle is the authenticator's wrapped credential, so `Debug`
/// (which reaches `-vvv` traces through the signer) prints only its length.
impl std::fmt::Debug for SecurityKeyIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecurityKeyIdentity")
            .field("algorithm", &self.algorithm)
            .field("application", &self.application)
            .field(
                "key_handle",
                &format_args!("<redacted, {} bytes>", self.key_handle.len()),
            )
            .field("flags", &self.flags)
            .field("fingerprint", &self.fingerprint)
            .field("path", &self.path)
            .finish()
    }
}

impl SecurityKeyIdentity {
    /// `Some` for authenticator-hosted keys, `None` for software keys.
    pub(super) fn from_private_key(key: &russh::keys::PrivateKey, path: &Path) -> Option<Self> {
        let (algorithm, application, key_handle, flags) = match key.key_data() {
            KeypairData::SkEd25519(sk) => (
                SkAlgorithm::Ed25519,
                sk.public().application().to_string(),
                sk.key_handle().to_vec(),
                sk.flags(),
            ),
            KeypairData::SkEcdsaSha2NistP256(sk) => (
                SkAlgorithm::EcdsaSha2NistP256,
                sk.public().application().to_string(),
                sk.key_handle().to_vec(),
                sk.flags(),
            ),
            _ => return None,
        };
        Some(Self {
            algorithm,
            application,
            key_handle: Zeroizing::new(key_handle),
            flags,
            fingerprint: key.public_key().fingerprint(HashAlg::Sha256).to_string(),
            path: path.to_path_buf(),
        })
    }

    fn wants_user_presence(&self) -> bool {
        self.flags & SK_FLAG_USER_PRESENCE_REQUIRED != 0
    }
}

/// Resolve and open the configured provider for one identity. Every failure
/// is reported before the key is offered, so the caller can move on to the
/// next identity without poisoning the transport.
pub(super) async fn open_security_key_provider(
    setting: Option<&str>,
    path: &Path,
) -> Result<Arc<dyn SecurityKeyProvider>, super::Error> {
    let unavailable = |reason: String| super::Error::SecurityKeyUnavailable {
        path: path.to_path_buf(),
        reason,
    };
    let source = resolve_provider_from_env(setting);
    match &source {
        ProviderSource::Disabled => {
            tracing::debug!(
                "ignoring authenticator-hosted key {} as no SecurityKeyProvider has been specified",
                path.display()
            );
            return Err(unavailable(SecurityKeyError::NoProvider.to_string()));
        }
        ProviderSource::Internal | ProviderSource::Library(_) => {}
    }
    let opened = tokio::task::spawn_blocking(move || open_provider(&source))
        .await
        .map_err(super::Error::JoinError)?;
    match opened {
        Ok(provider) => Ok(Arc::from(provider)),
        Err(error) => {
            crate::warningln!("{error}");
            Err(unavailable(error.to_string()))
        }
    }
}

/// Serializes every provider call in the process. sk-api makes no
/// thread-safety promise and OpenSSH never calls a provider concurrently
/// (each signature runs in its own `ssh-sk-helper`), while bssh may
/// authenticate to many hosts at once.
///
/// The lock is an async FIFO mutex acquired before the blocking task is
/// spawned, and the owned guard moves into that task. Waiting for a touch on
/// one host therefore occupies a single blocking thread rather than one per
/// queued host, which would otherwise exhaust tokio's blocking pool and stall
/// `tokio::fs` and DNS for every connection. A connection that times out
/// while queued leaves the queue without ever reaching the provider, so the
/// user is never asked to touch the key for a dead connection. Once the call
/// has started, the guard lives in the blocking task, so a dropped
/// authentication future cannot release it while the provider is running.
static PROVIDER_CALL_LOCK: LazyLock<Arc<tokio::sync::Mutex<()>>> =
    LazyLock::new(|| Arc::new(tokio::sync::Mutex::new(())));

/// Resolve the provider for an `sk-*` identity file before its private half
/// is decrypted, as OpenSSH skips such keys from their public half when no
/// provider is configured. The public key of an OpenSSH-format private key is
/// stored unencrypted, so this never prompts. Returns `None` for software
/// keys and for files that are not OpenSSH-format private keys (the regular
/// loader reports those).
pub(super) async fn preflight_security_key_file(
    setting: Option<&str>,
    path: &Path,
) -> Result<Option<Arc<dyn SecurityKeyProvider>>, super::Error> {
    let Ok(text) = tokio::fs::read_to_string(path).await.map(Zeroizing::new) else {
        return Ok(None);
    };
    let Ok(key) = russh::keys::ssh_key::PrivateKey::from_openssh(text.as_bytes()) else {
        return Ok(None);
    };
    if !matches!(
        key.algorithm(),
        russh::keys::ssh_key::Algorithm::SkEd25519
            | russh::keys::ssh_key::Algorithm::SkEcdsaSha2NistP256
    ) {
        return Ok(None);
    }
    open_security_key_provider(setting, path).await.map(Some)
}

/// Signs `to_sign` with the provider and returns it with the signature
/// appended, which is what russh expects back from a [`russh::Signer`].
#[derive(Debug)]
pub(super) struct SecurityKeySigner {
    provider: Arc<dyn SecurityKeyProvider>,
    identity: Arc<SecurityKeyIdentity>,
    /// `BatchMode no`: a touch notice may be printed and a PIN prompted. A
    /// program may show the notice in either case.
    interactive: bool,
}

impl SecurityKeySigner {
    pub(super) fn new(
        provider: Arc<dyn SecurityKeyProvider>,
        identity: SecurityKeyIdentity,
        interactive: bool,
    ) -> Self {
        Self {
            provider,
            identity: Arc::new(identity),
            interactive,
        }
    }

    pub(super) async fn sign_blob(&self, data: Vec<u8>) -> Result<Vec<u8>, super::Error> {
        let failed = |reason: String| super::Error::SecurityKeySignFailed {
            path: self.identity.path.clone(),
            reason,
        };
        // `sshsk_sign` refuses a malformed key before opening the provider;
        // doing the same here also keeps the touch notice from appearing for
        // a signature that will never be attempted.
        SkSignRequest {
            algorithm: self.identity.algorithm,
            data: &data,
            application: &self.identity.application,
            key_handle: &self.identity.key_handle,
            flags: self.identity.flags,
        }
        .validate()
        .map_err(|error| failed(error.to_string()))?;
        let notice = if self.identity.wants_user_presence() {
            super::login_wait::note_question();
            touch_notice(!self.interactive)
        } else {
            TouchNotice::Silent
        };
        let data = Arc::new(data);
        let mut pin: Option<Zeroizing<String>> = None;
        let mut retried = false;
        loop {
            let provider = Arc::clone(&self.provider);
            let identity = Arc::clone(&self.identity);
            let data = Arc::clone(&data);
            let attempt_pin = pin.clone();
            let turn = Arc::clone(&PROVIDER_CALL_LOCK).lock_owned();
            let serialized = super::login_wait::count_wait(turn).await;
            // Announced only once this identity holds the provider, so the
            // notice matches the authenticator that is actually waiting
            // (`identity_sign` notifies again on the PIN retry as well).
            let text = format!(
                "Confirm user presence for key {} {}",
                self.identity.algorithm.ssh_name(),
                self.identity.fingerprint
            );
            let shown = match &notice {
                TouchNotice::Stderr => {
                    crate::diagnosticln!("{text}");
                    None
                }
                TouchNotice::Program(program) => {
                    Some(show_notice(program.clone(), text, SIGN_TIMEOUT))
                }
                TouchNotice::Silent => None,
            };
            let result = tokio::task::spawn_blocking(move || {
                let _serialized = serialized;
                let request = SkSignRequest {
                    algorithm: identity.algorithm,
                    data: &data,
                    application: &identity.application,
                    key_handle: &identity.key_handle,
                    flags: identity.flags,
                };
                provider.sign(&request, attempt_pin.as_deref().map(String::as_str))
            })
            .await
            .map_err(super::Error::JoinError)?;
            drop(shown);
            match result {
                Ok(response) => {
                    if notice == TouchNotice::Stderr {
                        crate::diagnosticln!("User presence confirmed");
                    }
                    return encode_signature(self.identity.algorithm, &response)
                        .map_err(|error| failed(error.to_string()));
                }
                Err(SecurityKeyError::PinRequired)
                    if !retried && pin.is_none() && self.interactive =>
                {
                    retried = true;
                    // The next identity may need no PIN.
                    crate::utils::ask::availability().map_err(|reason| {
                        super::Error::SecurityKeyPinUnavailable {
                            path: self.identity.path.clone(),
                            reason,
                        }
                    })?;
                    pin = Some(self.prompt_pin().await?);
                }
                Err(error) => return Err(failed(error.to_string())),
            }
        }
    }

    async fn prompt_pin(&self) -> Result<Zeroizing<String>, super::Error> {
        let prompt = format!(
            "Enter PIN for {} key {}: ",
            self.identity.algorithm.ssh_name(),
            crate::ssh::ssh_config::diagnostic::escape_path(&self.identity.path)
        );
        // russh does not read the connection before it has the signature, so an
        // end during this wait is not seen.
        let turn = Arc::new(super::login_wait::take_turn(|| false).await?);
        super::login_prompt::ask_secret(&turn, "security key PIN", prompt).await
    }
}

impl russh::Signer for SecurityKeySigner {
    type Error = super::Error;

    async fn auth_sign(
        &mut self,
        _key: &russh::keys::agent::AgentIdentity,
        _hash_alg: Option<HashAlg>,
        to_sign: Vec<u8>,
    ) -> Result<Vec<u8>, Self::Error> {
        let signed = match self.sign_blob(to_sign.clone()).await {
            Ok(blob) => {
                let mut signed = to_sign;
                blob.as_slice()
                    .encode(&mut signed)
                    .map(|()| signed)
                    .map_err(|error| super::Error::SecurityKeySignFailed {
                        path: self.identity.path.clone(),
                        reason: error.to_string(),
                    })
            }
            Err(error) => Err(error),
        };
        match signed {
            Ok(signed) => Ok(signed),
            Err(error) => {
                // OpenSSH reports "sign_and_send_pubkey: signing failed for
                // ..." and moves on to the next identity.
                match &error {
                    super::Error::SecurityKeySignFailed { .. } => crate::warningln!("{error}"),
                    // Told at the end, and only if no other method succeeds.
                    super::Error::SecurityKeyPinUnavailable { .. } => tracing::info!("{error}"),
                    other => crate::warningln!(
                        "security key signing failed for {}: {other}",
                        self.identity.path.display()
                    ),
                }
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use crate::ssh::security_key::SkSignResponse;
    use russh::keys::ssh_key::private::SkEd25519 as SkEd25519Private;
    use russh::keys::ssh_key::public::{Ed25519PublicKey, SkEd25519 as SkEd25519Public};
    use russh::keys::ssh_key::{PrivateKey, private};

    fn sk_ed25519_key(flags: u8) -> PrivateKey {
        let public = SkEd25519Public::new(Ed25519PublicKey([9u8; 32]), "ssh:example");
        let private = SkEd25519Private::new(public, flags, vec![1, 2, 3, 4]).unwrap();
        PrivateKey::new(KeypairData::SkEd25519(private), "test").unwrap()
    }

    /// `(algorithm, data, application, key_handle, flags, had_pin)`
    type RecordedCall = (SkAlgorithm, Vec<u8>, String, Vec<u8>, u8, bool);

    #[derive(Debug, Default)]
    struct RecordingProvider {
        calls: Mutex<Vec<RecordedCall>>,
        fail_until_pin: bool,
    }

    impl SecurityKeyProvider for RecordingProvider {
        fn sign(
            &self,
            request: &SkSignRequest<'_>,
            pin: Option<&str>,
        ) -> Result<SkSignResponse, SecurityKeyError> {
            self.calls.lock().unwrap().push((
                request.algorithm,
                request.data.to_vec(),
                request.application.to_string(),
                request.key_handle.to_vec(),
                request.flags,
                pin.is_some(),
            ));
            if self.fail_until_pin && pin.is_none() {
                return Err(SecurityKeyError::PinRequired);
            }
            Ok(SkSignResponse {
                flags: request.flags,
                counter: 7,
                sig_r: Zeroizing::new(vec![0x5a; 64]),
                sig_s: Zeroizing::new(Vec::new()),
            })
        }

        fn describe(&self) -> String {
            "recording".to_string()
        }
    }

    #[test]
    fn identity_is_extracted_only_from_sk_private_keys() {
        let key = sk_ed25519_key(0x01);
        let identity = SecurityKeyIdentity::from_private_key(&key, Path::new("/k")).unwrap();
        assert_eq!(identity.algorithm, SkAlgorithm::Ed25519);
        assert_eq!(identity.application, "ssh:example");
        assert_eq!(&identity.key_handle[..], &[1, 2, 3, 4]);
        assert!(identity.wants_user_presence());
        assert!(identity.fingerprint.starts_with("SHA256:"));

        let software =
            PrivateKey::random(&mut rand::rng(), russh::keys::ssh_key::Algorithm::Ed25519).unwrap();
        assert!(SecurityKeyIdentity::from_private_key(&software, Path::new("/k")).is_none());
        let _ = private::KeypairData::Ed25519;
    }

    #[tokio::test]
    async fn signer_appends_the_provider_signature_to_the_request() {
        let key = sk_ed25519_key(0x01);
        let identity = SecurityKeyIdentity::from_private_key(&key, Path::new("/k")).unwrap();
        let provider = Arc::new(RecordingProvider::default());
        let mut signer = SecurityKeySigner::new(provider.clone(), identity, false);
        let to_sign = vec![0xaa, 0xbb, 0xcc];
        let signed = russh::Signer::auth_sign(
            &mut signer,
            &key.public_key().clone().into(),
            None,
            to_sign.clone(),
        )
        .await
        .unwrap();
        assert_eq!(&signed[..3], &to_sign[..]);
        let blob_len = u32::from_be_bytes(signed[3..7].try_into().unwrap()) as usize;
        let blob = &signed[7..];
        assert_eq!(blob.len(), blob_len);
        assert_eq!(&blob[4..30], b"sk-ssh-ed25519@openssh.com");
        assert_eq!(blob[blob.len() - 5], 0x01);
        assert_eq!(&blob[blob.len() - 4..], &7u32.to_be_bytes());

        let calls = provider.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        let (algorithm, data, application, key_handle, flags, had_pin) = &calls[0];
        assert_eq!(*algorithm, SkAlgorithm::Ed25519);
        assert_eq!(data, &to_sign, "the provider hashes the raw message itself");
        assert_eq!(application, "ssh:example");
        assert_eq!(key_handle, &[1, 2, 3, 4]);
        assert_eq!(*flags, 0x01);
        assert!(!had_pin);
    }

    #[test]
    fn identity_debug_output_redacts_the_key_handle() {
        let public = SkEd25519Public::new(Ed25519PublicKey([9u8; 32]), "ssh:example");
        let handle = vec![0xde, 0xad, 0xbe, 0xef, 0x42];
        let private = SkEd25519Private::new(public, 0x01, handle).unwrap();
        let key = PrivateKey::new(KeypairData::SkEd25519(private), "test").unwrap();
        let identity = SecurityKeyIdentity::from_private_key(&key, Path::new("/k")).unwrap();
        let rendered = format!("{identity:?}");
        assert!(rendered.contains("<redacted, 5 bytes>"), "{rendered}");
        for leaked in ["222, 173, 190, 239", "0xde", "de, ad", "deadbeef"] {
            assert!(!rendered.contains(leaked), "{rendered}");
        }
        let signer =
            SecurityKeySigner::new(Arc::new(RecordingProvider::default()), identity, false);
        assert!(!format!("{signer:?}").contains("222, 173, 190, 239"));
    }

    #[tokio::test]
    async fn a_key_without_an_application_never_reaches_the_provider() {
        let public = SkEd25519Public::new(Ed25519PublicKey([9u8; 32]), "");
        let private = SkEd25519Private::new(public, 0x01, vec![1, 2]).unwrap();
        let key = PrivateKey::new(KeypairData::SkEd25519(private), "test").unwrap();
        let identity = SecurityKeyIdentity::from_private_key(&key, Path::new("/k")).unwrap();
        let provider = Arc::new(RecordingProvider::default());
        let signer = SecurityKeySigner::new(provider.clone(), identity, false);
        let error = signer.sign_blob(vec![1]).await.unwrap_err();
        assert!(
            matches!(
                &error,
                super::super::Error::SecurityKeySignFailed { reason, .. }
                    if reason.contains("no application")
            ),
            "{error:?}"
        );
        assert!(provider.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn pin_required_in_batch_mode_fails_without_prompting() {
        let key = sk_ed25519_key(0x05);
        let identity = SecurityKeyIdentity::from_private_key(&key, Path::new("/k")).unwrap();
        let provider = Arc::new(RecordingProvider {
            fail_until_pin: true,
            ..RecordingProvider::default()
        });
        let signer = SecurityKeySigner::new(provider.clone(), identity, false);
        let error = signer.sign_blob(vec![1]).await.unwrap_err();
        match error {
            super::super::Error::SecurityKeySignFailed { path, reason } => {
                assert_eq!(path, Path::new("/k"));
                assert!(reason.contains("PIN required"), "{reason}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert_eq!(provider.calls.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn provider_errors_name_the_identity() {
        #[derive(Debug)]
        struct Absent;
        impl SecurityKeyProvider for Absent {
            fn sign(
                &self,
                _: &SkSignRequest<'_>,
                _: Option<&str>,
            ) -> Result<SkSignResponse, SecurityKeyError> {
                Err(SecurityKeyError::DeviceNotFound)
            }
            fn describe(&self) -> String {
                "absent".to_string()
            }
        }
        let key = sk_ed25519_key(0x01);
        let identity = SecurityKeyIdentity::from_private_key(&key, Path::new("/id_sk")).unwrap();
        let signer = SecurityKeySigner::new(Arc::new(Absent), identity, true);
        let error = signer.sign_blob(vec![1]).await.unwrap_err().to_string();
        assert!(error.contains("/id_sk"), "{error}");
        assert!(error.contains("device not found"), "{error}");
    }

    #[tokio::test]
    async fn an_internal_provider_past_its_deadline_fails_the_signature() {
        use crate::ssh::security_key::internal::mock::{
            Credential, CredentialKey, Fido2Config, Flood, MockAuthenticator, MockBackend, Protocol,
        };
        use crate::ssh::security_key::internal::{InternalProvider, Timing};

        let mut config = Fido2Config::plain();
        config.options.insert("uv".to_string(), false);
        let credential = Credential {
            rp_id: "ssh:example".to_string(),
            id: vec![1, 2, 3, 4],
            key: CredentialKey::ed25519(1),
        };
        let mut stalled = MockAuthenticator::new(Protocol::Fido2(config), Some(credential));
        stalled.stall = Some((Flood::Keepalive, std::time::Duration::from_secs(3)));
        let mut backend = MockBackend::default();
        backend.add("/dev/hidraw1", stalled);
        let provider = InternalProvider::with_backend(Arc::new(backend)).with_timing(Timing {
            sign_timeout: std::time::Duration::from_millis(200),
            ..Timing::default()
        });
        let key = sk_ed25519_key(0x01);
        let identity = SecurityKeyIdentity::from_private_key(&key, Path::new("/id_sk")).unwrap();
        let signer = SecurityKeySigner::new(Arc::new(provider), identity, true);
        // Twice: the second call gets the provider lock back from the first.
        for _ in 0..2 {
            let error = signer.sign_blob(vec![1]).await.unwrap_err().to_string();
            assert!(error.contains("/id_sk"), "{error}");
            assert!(
                error.contains("timed out waiting for the security key"),
                "{error}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn provider_calls_never_overlap_across_signers() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Debug, Default)]
        struct OverlapProbe {
            in_flight: AtomicUsize,
            max_in_flight: AtomicUsize,
        }
        impl SecurityKeyProvider for OverlapProbe {
            fn sign(
                &self,
                request: &SkSignRequest<'_>,
                _: Option<&str>,
            ) -> Result<SkSignResponse, SecurityKeyError> {
                let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                self.max_in_flight.fetch_max(now, Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_millis(30));
                self.in_flight.fetch_sub(1, Ordering::SeqCst);
                Ok(SkSignResponse {
                    flags: request.flags,
                    counter: 1,
                    sig_r: Zeroizing::new(vec![0x5a; 64]),
                    sig_s: Zeroizing::new(Vec::new()),
                })
            }
            fn describe(&self) -> String {
                "overlap-probe".to_string()
            }
        }

        let provider = Arc::new(OverlapProbe::default());
        let key = sk_ed25519_key(0x00);
        let tasks = (0..4)
            .map(|_| {
                let identity =
                    SecurityKeyIdentity::from_private_key(&key, Path::new("/k")).unwrap();
                let signer = SecurityKeySigner::new(provider.clone(), identity, false);
                tokio::spawn(async move { signer.sign_blob(vec![1, 2, 3]).await })
            })
            .collect::<Vec<_>>();
        for task in tasks {
            task.await.unwrap().unwrap();
        }
        assert_eq!(provider.max_in_flight.load(Ordering::SeqCst), 1);
    }

    /// A provider that blocks inside `sign` until released, standing in for
    /// an authenticator that waits for a touch.
    #[derive(Debug, Default)]
    struct GatedProvider {
        calls: std::sync::atomic::AtomicUsize,
        open: Mutex<bool>,
        opened: std::sync::Condvar,
    }

    impl GatedProvider {
        fn calls(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn release(&self) {
            *self.open.lock().unwrap_or_else(|e| e.into_inner()) = true;
            self.opened.notify_all();
        }

        async fn wait_for_calls(&self, expected: usize) {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            while self.calls() < expected {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "provider never reached {expected} calls"
                );
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        }
    }

    impl SecurityKeyProvider for GatedProvider {
        fn sign(
            &self,
            request: &SkSignRequest<'_>,
            _: Option<&str>,
        ) -> Result<SkSignResponse, SecurityKeyError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
            while !*open {
                open = self.opened.wait(open).unwrap_or_else(|e| e.into_inner());
            }
            Ok(SkSignResponse {
                flags: request.flags,
                counter: 1,
                sig_r: Zeroizing::new(vec![0x5a; 64]),
                sig_s: Zeroizing::new(Vec::new()),
            })
        }

        fn describe(&self) -> String {
            "gated".to_string()
        }
    }

    /// Releases the gate even when an assertion fails, so a blocked provider
    /// thread never outlives the test.
    struct ReleaseOnDrop(Arc<GatedProvider>);

    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.0.release();
        }
    }

    fn gated_signer(provider: &Arc<GatedProvider>) -> SecurityKeySigner {
        let key = sk_ed25519_key(0x00);
        let identity = SecurityKeyIdentity::from_private_key(&key, Path::new("/k")).unwrap();
        SecurityKeySigner::new(
            Arc::clone(provider) as Arc<dyn SecurityKeyProvider>,
            identity,
            false,
        )
    }

    /// A connection that gives up (ConnectTimeout) while another host holds
    /// the authenticator must leave the queue: it must never reach the
    /// provider afterwards and ask for a touch nobody is waiting for.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancelled_queued_signature_never_reaches_the_provider() {
        let provider = Arc::new(GatedProvider::default());
        let _release = ReleaseOnDrop(Arc::clone(&provider));

        let holder = gated_signer(&provider);
        let holder = tokio::spawn(async move { holder.sign_blob(vec![1]).await });
        provider.wait_for_calls(1).await;

        let queued = gated_signer(&provider);
        let queued = tokio::spawn(async move { queued.sign_blob(vec![2]).await });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        queued.abort();
        assert!(queued.await.unwrap_err().is_cancelled());

        provider.release();
        holder.await.unwrap().unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert_eq!(
            provider.calls(),
            1,
            "the cancelled signature was still sent to the provider"
        );
    }

    /// Its server may hang up meanwhile, which shows only after the signature.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_wait_for_the_touch_of_another_host_is_named_as_a_possible_cause() {
        use super::super::Error;
        use super::super::login_wait::{
            ConnectionEnd, connect_again_once, explain_lost_connection, start_authentication,
        };

        let provider = Arc::new(GatedProvider::default());
        let _release = ReleaseOnDrop(Arc::clone(&provider));
        let holder = gated_signer(&provider);
        let holder = tokio::spawn(async move { holder.sign_blob(vec![1]).await });
        provider.wait_for_calls(1).await;

        let login = connect_again_once("host", || async {
            let end = ConnectionEnd::default();
            start_authentication(end.clone());
            gated_signer(&provider).sign_blob(vec![2]).await?;
            end.record_error(&russh::Error::Disconnect.into());
            Err::<(), _>(explain_lost_connection(russh::Error::Disconnect.into()).await)
        });
        let touch = async {
            tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
            provider.release();
        };
        let (result, ()) = tokio::join!(login, touch);
        let error = result.unwrap_err();
        assert!(
            matches!(error, Error::DisconnectedAfterWait { .. }),
            "{error}"
        );
        holder.await.unwrap().unwrap();
    }

    /// Hosts queued behind a touch must not each pin a blocking thread: with
    /// a small blocking pool, unrelated `spawn_blocking` work (tokio::fs, DNS)
    /// still has to run while the authenticator waits.
    #[test]
    fn queued_signatures_do_not_occupy_blocking_threads() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let provider = Arc::new(GatedProvider::default());
        let release = ReleaseOnDrop(Arc::clone(&provider));
        runtime.block_on(async {
            let signers = (0..4)
                .map(|index| {
                    let signer = gated_signer(&provider);
                    tokio::spawn(async move { signer.sign_blob(vec![index]).await })
                })
                .collect::<Vec<_>>();
            provider.wait_for_calls(1).await;
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;

            let unrelated = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                tokio::task::spawn_blocking(|| 42),
            )
            .await;
            provider.release();
            assert_eq!(
                unrelated
                    .expect("blocking pool exhausted by queued security-key signers")
                    .unwrap(),
                42
            );
            for signer in signers {
                signer.await.unwrap().unwrap();
            }
        });
        drop(release);
        drop(runtime);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn disabled_providers_are_skipped_and_internal_opens_before_offering_the_key() {
        let path = Path::new("/home/u/.ssh/id_ed25519_sk");
        let error = open_security_key_provider(Some("none"), path)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            super::super::Error::SecurityKeyUnavailable { .. }
        ));
        assert!(super::super::authentication::is_retryable_rejection(&error));

        // `internal` (and the unset default) opens the built-in provider
        // without touching any device; devices are looked up at sign time.
        let provider = open_security_key_provider(Some("internal"), path)
            .await
            .unwrap();
        assert_eq!(provider.describe(), "internal");
        let provider = open_security_key_provider(None, path).await.unwrap();
        assert_eq!(provider.describe(), "internal");

        let error = open_security_key_provider(Some("/nonexistent/provider.so"), path)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("dlopen failed"), "{error}");
        assert!(super::super::authentication::is_retryable_rejection(&error));
    }

    /// Waits for a touch: until the notice with the number of this call is
    /// shown, or without end if `hangs`. The first call asks for a PIN.
    #[derive(Debug)]
    struct TouchProvider {
        calls: Mutex<usize>,
        hangs: bool,
    }

    impl SecurityKeyProvider for TouchProvider {
        fn sign(
            &self,
            request: &SkSignRequest<'_>,
            pin: Option<&str>,
        ) -> Result<SkSignResponse, SecurityKeyError> {
            let call = {
                let mut calls = self.calls.lock().unwrap();
                *calls += 1;
                *calls
            };
            let started = std::time::Instant::now();
            loop {
                let shown = std::fs::read_to_string("calls").unwrap_or_default();
                if shown.matches("none|Confirm").count() >= call && !self.hangs {
                    break;
                }
                assert!(started.elapsed() < std::time::Duration::from_secs(60));
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            match pin {
                None => Err(SecurityKeyError::PinRequired),
                Some(pin) => {
                    assert_eq!(pin, "1234");
                    RecordingProvider::default().sign(request, None)
                }
            }
        }

        fn describe(&self) -> String {
            "touch".to_string()
        }
    }

    /// Run the test `name` again in `directory` with an askpass program that
    /// logs its calls. The program is chosen by the environment.
    fn with_askpass(name: &str, directory: &Path) -> std::process::Child {
        use nix::sys::signal::{self, SigHandler, Signal};
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::process::CommandExt as _;

        let program = directory.join("askpass");
        // A notice stays until it is ended, which takes a moment.
        let script = r#"#!/bin/sh
mkdir running 2>/dev/null || echo overlap >> calls
trap 'sleep 0.1; echo ended >> calls; rmdir running; exit' TERM
echo "$SSH_ASKPASS_PROMPT|$1" >> calls
[ -z "$SSH_ASKPASS_PROMPT" ] && { echo 1234; rmdir running; exit; }
echo $$ > pid
for _ in 1 2 3 4 5 6; do sleep 10 & wait; done
"#;
        std::fs::write(&program, script).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        let module = module_path!().split_once("::").unwrap().1;
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        // A shell that starts the tests with `&` makes them ignore some signals.
        // SAFETY: `signal` is async-signal-safe.
        unsafe {
            command.pre_exec(|| {
                for signal in [Signal::SIGINT, Signal::SIGQUIT, Signal::SIGTERM] {
                    signal::signal(signal, SigHandler::SigDfl)?;
                }
                Ok(())
            });
        }
        command
            .args(["--exact", &format!("{module}::{name}"), "--nocapture"])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", directory)
            .env("SSH_ASKPASS", program)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("BSSH_TEST_ASKPASS", "1")
            .current_dir(directory)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            // Not a terminal, where the notice would be printed instead.
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap()
    }

    /// Wait for the end of `child`, or kill it after a time limit.
    fn wait_for(child: &mut std::process::Child) -> std::process::ExitStatus {
        let started = std::time::Instant::now();
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return status;
            }
            if started.elapsed() > std::time::Duration::from_secs(60) {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("the test hung");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    async fn sign_by_touch(
        hangs: bool,
        interactive: bool,
    ) -> Result<Vec<u8>, crate::ssh::tokio_client::Error> {
        let provider = Arc::new(TouchProvider {
            calls: Mutex::default(),
            hangs,
        });
        sign_with(provider, interactive).await
    }

    async fn sign_with(
        provider: Arc<TouchProvider>,
        interactive: bool,
    ) -> Result<Vec<u8>, crate::ssh::tokio_client::Error> {
        let key = sk_ed25519_key(0x01);
        let identity = SecurityKeyIdentity::from_private_key(&key, Path::new("/k")).unwrap();
        SecurityKeySigner::new(provider, identity, interactive)
            .sign_blob(vec![1])
            .await
    }

    /// A file that the askpass program writes in the current directory.
    fn read(name: &str) -> String {
        std::fs::read_to_string(name).unwrap_or_default()
    }

    async fn wait_until(condition: impl Fn() -> bool) {
        let started = std::time::Instant::now();
        while !condition() {
            assert!(started.elapsed() < std::time::Duration::from_secs(40));
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    async fn a_program_shows_the_touch_notice_and_makes_way_for_the_pin() {
        if std::env::var_os("BSSH_TEST_ASKPASS").is_some() {
            sign_by_touch(false, true).await.unwrap();
            wait_until(|| read("calls").matches("ended").count() == 2).await;
            // BatchMode shows the notice but does not ask for the PIN.
            std::fs::rename("calls", "interactive").unwrap();
            sign_by_touch(false, false).await.unwrap_err();
            wait_until(|| read("calls").contains("ended")).await;
            return;
        }
        let directory = tempfile::TempDir::new().unwrap();
        let name = "a_program_shows_the_touch_notice_and_makes_way_for_the_pin";
        let status = wait_for(&mut with_askpass(name, directory.path()));
        let read = |file| std::fs::read_to_string(directory.path().join(file)).unwrap();
        assert!(status.success(), "{status}");
        let identity = SecurityKeyIdentity::from_private_key(&sk_ed25519_key(1), Path::new("/k"));
        let notice = format!(
            "none|Confirm user presence for key sk-ssh-ed25519@openssh.com {}\nended\n",
            identity.unwrap().fingerprint
        );
        let pin = "|Enter PIN for sk-ssh-ed25519@openssh.com key /k: \n";
        assert_eq!(read("interactive"), format!("{notice}{pin}{notice}"));
        assert_eq!(read("calls"), notice);
    }

    /// Hosts ask one after the other, and a touch may take two minutes.
    #[tokio::test]
    async fn questions_of_other_hosts_do_not_wait_for_a_touch_nor_a_touch_for_them() {
        use super::super::login_prompt::{ask_password, lock_auth_prompt};

        let shown = || read("calls").matches("none|Confirm").count();
        if std::env::var_os("BSSH_TEST_ASKPASS").is_some() {
            // The authenticator is reached while another host has its turn.
            let turn = lock_auth_prompt().await;
            let provider = Arc::new(TouchProvider {
                calls: Mutex::default(),
                hangs: true,
            });
            let signing = tokio::spawn(sign_with(Arc::clone(&provider), true));
            wait_until(|| *provider.calls.lock().unwrap() == 1).await;
            assert_eq!(shown(), 0);
            drop(turn);

            // Then the notice comes, makes way for a question, and comes back.
            wait_until(|| shown() == 1).await;
            let answer = ask_password("Other host: ".into()).await.unwrap();
            assert_eq!(answer.as_str(), "1234");
            wait_until(|| shown() == 2).await;
            signing.abort();
            wait_until(|| read("calls").matches("ended").count() == 2).await;
            // The provider still waits for the touch.
            std::process::exit(0);
        }
        let directory = tempfile::TempDir::new().unwrap();
        let name = "questions_of_other_hosts_do_not_wait_for_a_touch_nor_a_touch_for_them";
        let status = wait_for(&mut with_askpass(name, directory.path()));
        assert!(status.success(), "{status}");
        let calls = std::fs::read_to_string(directory.path().join("calls")).unwrap();
        let kinds: Vec<_> = calls
            .lines()
            .map(|line| line.split(" user presence").next().unwrap())
            .collect();
        let notice = "none|Confirm";
        assert_eq!(kinds, [notice, "ended", "|Other host: ", notice, "ended"]);
    }

    /// Like an encrypted key: the next identity may need no PIN.
    #[tokio::test]
    async fn a_pin_that_nobody_can_enter_only_skips_the_key() {
        let key = sk_ed25519_key(0x01);
        let identity = SecurityKeyIdentity::from_private_key(&key, Path::new("/k")).unwrap();
        let provider = Arc::new(RecordingProvider {
            fail_until_pin: true,
            ..Default::default()
        });
        let signer = SecurityKeySigner::new(provider.clone(), identity, true);
        let error = signer.sign_blob(vec![1]).await.unwrap_err();
        assert!(
            matches!(error, super::super::Error::SecurityKeyPinUnavailable { .. }),
            "{error}"
        );
        assert!(error.to_string().contains("SSH_ASKPASS"), "{error}");
        assert!(super::super::authentication::is_retryable_rejection(&error));
        assert_eq!(provider.calls.lock().unwrap().len(), 1);
    }

    /// The notice is not a prompt that waits for an answer, but a signal and a
    /// cancelled login must not leave it behind either.
    #[tokio::test]
    async fn a_signal_or_a_cancelled_login_ends_the_touch_notice() {
        const CANCEL: &str = "cancel";
        if std::env::var_os("BSSH_TEST_ASKPASS").is_some() {
            let signing = tokio::spawn(sign_by_touch(true, true));
            while !Path::new("pid").exists() {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            while !Path::new(CANCEL).exists() {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            signing.abort();
            wait_until(|| read("calls").contains("ended")).await;
            std::fs::write("cancelled", "").unwrap();
            // The provider still waits for the touch.
            std::process::exit(0);
        }
        use nix::sys::signal::{Signal, kill};
        use nix::unistd::Pid;
        use std::os::unix::process::ExitStatusExt as _;

        let name = "a_signal_or_a_cancelled_login_ends_the_touch_notice";
        for signal in [Some(Signal::SIGTERM), Some(Signal::SIGINT), None] {
            let directory = tempfile::TempDir::new().unwrap();
            let mut child = with_askpass(name, directory.path());
            let started = std::time::Instant::now();
            let path = directory.path().join("pid");
            let program = loop {
                let pid = std::fs::read_to_string(&path).unwrap_or_default();
                if let Ok(pid) = pid.trim().parse() {
                    break Pid::from_raw(pid);
                }
                if started.elapsed() > std::time::Duration::from_secs(60) {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    panic!("no notice was shown");
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            };
            match signal {
                Some(signal) => kill(Pid::from_raw(child.id() as i32), signal).unwrap(),
                None => std::fs::write(directory.path().join(CANCEL), "").unwrap(),
            }
            let status = wait_for(&mut child);
            assert_eq!(status.signal(), signal.map(|signal| signal as i32));
            assert_eq!(
                directory.path().join("cancelled").exists(),
                signal.is_none()
            );
            assert!(kill(program, None).is_err(), "the program is left");
        }
    }
}
