use super::*;

impl NativeOrchestrator {
    pub fn scan_isos(&self) -> Result<IsoScanReport> {
        self.operation_checkpoint("iso_scan_started")?;
        let operation_id = self.active_operation_id()?;
        let backend = (self.backend_factory)()?;
        let environment = backend.host_environment();
        if environment.architecture != "x86_64" {
            bail!("ENVIRONMENT_BLOCKED: Windows x64 ISOs require an x86_64 host");
        }
        let paths = discover_isos(&self.workspace)?;
        self.store.append_operation_event(
            &operation_id,
            "INTENT",
            "iso_scan_scope_discovered",
            &json!({"scope":self.workspace,"discovered":paths.len()}),
            None,
            Some("iso-scan-scope"),
        )?;
        let mut resources = Vec::new();
        let mut failures = Vec::new();
        let mut inspected = Vec::new();
        for (offset, path) in paths.iter().enumerate() {
            let index = offset + 1;
            self.operation_checkpoint(&format!("iso_inspection_{index}_of_{}", paths.len()))?;
            let requested_key = format!("iso-inspection-{index}-requested");
            self.store.append_operation_event(
                &operation_id,
                "SIDE_EFFECT_REQUESTED",
                "iso_inspection_requested",
                &json!({"index":index,"total":paths.len(),"path":path}),
                None,
                Some(&requested_key),
            )?;
            match backend.inspect_iso(path) {
                Ok(inspection) => {
                    resources.push(self.persist_iso(&inspection)?);
                    inspected.push(json!({"index":index,"path":path,"status":"REGISTERED"}));
                }
                Err(error) => {
                    let failure = json!({
                        "path": path,
                        "code": "ISO_INSPECTION_FAILED",
                        "message": format!("{error:#}"),
                    });
                    inspected.push(json!({"index":index,"path":path,"status":"FAILED"}));
                    failures.push(failure);
                }
            }
            let observed_key = format!("iso-inspection-{index}-observed");
            self.store.append_operation_event(
                &operation_id,
                "SIDE_EFFECT_OBSERVED",
                "iso_inspection_observed",
                inspected.last().expect("inspection result was recorded"),
                None,
                Some(&observed_key),
            )?;
        }
        Ok(IsoScanReport {
            schema_version: 1,
            scan_scope: self.workspace.clone(),
            environment,
            discovered: paths.len(),
            inspected,
            resources,
            failures,
        })
    }

    pub fn register_iso(&self, source: &Path) -> Result<IsoResource> {
        self.operation_checkpoint("iso_registration_started")?;
        let path = if source.is_absolute() {
            source.to_path_buf()
        } else {
            self.workspace.join(source)
        };
        let backend = (self.backend_factory)()?;
        let environment = backend.host_environment();
        if environment.architecture != "x86_64" {
            bail!("ENVIRONMENT_BLOCKED: Windows x64 ISOs require an x86_64 host");
        }
        let inspection = backend.inspect_iso(&path)?;
        self.persist_iso(&inspection)
    }

    pub fn iso_resources(&self) -> Result<Vec<IsoResource>> {
        Ok(self.store.iso_resources()?)
    }

    pub fn iso_resource(&self, iso_id: &str) -> Result<IsoResource> {
        self.store
            .iso_resource(iso_id)?
            .ok_or_else(|| anyhow!("ISO resource {iso_id:?} does not exist"))
    }

    pub fn set_credential(
        &self,
        credential_id: &str,
        username: Option<&str>,
        password: &str,
    ) -> Result<CredentialReport> {
        self.operation_checkpoint("credential_write_started")?;
        validate_identifier("credential", credential_id)?;
        validate_strong_password(password)?;
        let protected = protect_secret(password)?;
        self.store.save_plaintext_credential(
            GUEST_CREDENTIAL_KIND,
            credential_id,
            username,
            &protected,
        )?;
        let store_target = format!("dpapi:current-user/{GUEST_CREDENTIAL_KIND}/{credential_id}");
        Ok(CredentialReport {
            credential_id: credential_id.to_owned(),
            username: username.map(str::to_owned),
            store_target,
            generated: false,
        })
    }

    pub fn show_credential(&self, credential_id: &str) -> Result<CredentialView> {
        validate_identifier("credential", credential_id)?;
        let password = self.credential_password(credential_id)?;
        let credential = self
            .store
            .plaintext_credential(GUEST_CREDENTIAL_KIND, credential_id)?;
        Ok(CredentialView {
            credential_id: credential_id.to_owned(),
            username: credential.and_then(|credential| credential.username),
            password,
            store_target: format!("dpapi:current-user/{GUEST_CREDENTIAL_KIND}/{credential_id}"),
            warning: "This operation intentionally reveals a VM administrator password. The stored blob is protected for the current Windows user; never send the response to logs, CI artifacts, or shell history.",
        })
    }

    pub fn credential_status(&self, credential_id: &str) -> Result<CredentialStatusReport> {
        validate_identifier("credential", credential_id)?;
        let credential = self
            .store
            .plaintext_credential(GUEST_CREDENTIAL_KIND, credential_id)?;
        Ok(CredentialStatusReport {
            credential_id: credential_id.to_owned(),
            present: credential.is_some(),
            username: credential.and_then(|value| value.username),
            scope: "global guest-admin credential; not project- or branch-scoped",
            store_target: format!("dpapi:current-user/{GUEST_CREDENTIAL_KIND}/{credential_id}"),
            secret_revealed: false,
        })
    }

    pub fn ensure_credential(
        &self,
        credential_id: &str,
        username: &str,
    ) -> Result<CredentialReport> {
        validate_identifier("credential", credential_id)?;
        if let Some(existing) = self
            .store
            .plaintext_credential(GUEST_CREDENTIAL_KIND, credential_id)?
        {
            let store_target =
                format!("dpapi:current-user/{GUEST_CREDENTIAL_KIND}/{credential_id}");
            let password = unprotect_secret(&existing.secret)?;
            if existing.username.as_deref() != Some(username)
                || !is_protected_secret(&existing.secret)
            {
                let protected = protect_secret(&password)?;
                self.store.save_plaintext_credential(
                    GUEST_CREDENTIAL_KIND,
                    credential_id,
                    Some(username),
                    &protected,
                )?;
            }
            return Ok(CredentialReport {
                credential_id: credential_id.to_owned(),
                username: Some(username.to_owned()),
                store_target,
                generated: false,
            });
        }
        let password = format!(
            "Wb!{}-{}a9Z#",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let protected = protect_secret(&password)?;
        self.store.save_plaintext_credential(
            GUEST_CREDENTIAL_KIND,
            credential_id,
            Some(username),
            &protected,
        )?;
        let store_target = format!("dpapi:current-user/{GUEST_CREDENTIAL_KIND}/{credential_id}");
        Ok(CredentialReport {
            credential_id: credential_id.to_owned(),
            username: Some(username.to_owned()),
            store_target,
            generated: true,
        })
    }

    pub(crate) fn credential_password(&self, credential_id: &str) -> Result<String> {
        let credential = self
            .store
            .plaintext_credential(GUEST_CREDENTIAL_KIND, credential_id)?
            .ok_or_else(|| {
                anyhow!("credential {credential_id:?} is missing from the project SQLite database")
            })?;
        let password = unprotect_secret(&credential.secret)?;
        if !is_protected_secret(&credential.secret) {
            let protected = protect_secret(&password)?;
            self.store.save_plaintext_credential(
                GUEST_CREDENTIAL_KIND,
                credential_id,
                credential.username.as_deref(),
                &protected,
            )?;
        }
        Ok(password)
    }

    pub(super) fn ensure_agent_tcp_token(&self, credential_id: &str) -> Result<String> {
        if let Some(credential) = self
            .store
            .plaintext_credential(AGENT_TCP_CREDENTIAL_KIND, credential_id)?
        {
            let token = unprotect_secret(&credential.secret)?;
            if !is_protected_secret(&credential.secret) {
                let protected = protect_secret(&token)?;
                self.store.save_plaintext_credential(
                    AGENT_TCP_CREDENTIAL_KIND,
                    credential_id,
                    credential.username.as_deref(),
                    &protected,
                )?;
            }
            return Ok(token);
        }
        let token = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let protected = protect_secret(&token)?;
        self.store.save_plaintext_credential(
            AGENT_TCP_CREDENTIAL_KIND,
            credential_id,
            None,
            &protected,
        )?;
        Ok(token)
    }

    pub(super) fn agent_tcp_token(&self, credential_id: &str) -> Result<String> {
        let credential = self
            .store
            .plaintext_credential(AGENT_TCP_CREDENTIAL_KIND, credential_id)?
            .ok_or_else(|| {
                anyhow!(
                    "agent TCP token {credential_id:?} is missing from the project SQLite database"
                )
            })?;
        unprotect_secret(&credential.secret)
    }

    pub fn load_base_spec(&self, source: &Path) -> Result<LoadedBaseSpec> {
        let source_path = if source.is_absolute() {
            source.to_path_buf()
        } else {
            self.workspace.join(source)
        };
        let source_path = fs::canonicalize(&source_path).with_context(|| {
            format!("failed to canonicalize base spec {}", source_path.display())
        })?;
        let text = fs::read_to_string(&source_path)
            .with_context(|| format!("failed to read base spec {}", source_path.display()))?;
        let spec: BaseSpec = serde_yaml::from_str(&text)
            .with_context(|| format!("invalid base spec {}", source_path.display()))?;
        validate_base_spec(&spec)?;
        let hash = content_hash(&spec)?;
        let base_dir = source_path
            .parent()
            .unwrap_or(&self.workspace)
            .to_path_buf();
        Ok(LoadedBaseSpec {
            spec,
            hash,
            source_path,
            base_dir,
        })
    }
}

#[cfg(windows)]
fn protect_secret(secret: &str) -> Result<String> {
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData},
    };
    let input = CRYPT_INTEGER_BLOB {
        cbData: secret.len() as u32,
        pbData: secret.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    let protected = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if protected == 0 {
        if cfg!(test) || std::env::var_os("WINBRANCH_CREDENTIAL_KEY_PATH").is_some() {
            return protect_secret_with_local_key(secret);
        }
        bail!(
            "CREDENTIAL_PROTECTION_FAILED: Windows DPAPI could not protect the secret: {}",
            std::io::Error::last_os_error()
        );
    }
    let bytes = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) };
    let encoded = format!("dpapi:v1:{}", hex::encode(bytes));
    unsafe { LocalFree(output.pbData.cast()) };
    Ok(encoded)
}

#[cfg(windows)]
fn unprotect_secret(stored: &str) -> Result<String> {
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
        },
    };
    let Some(encoded) = stored.strip_prefix("dpapi:v1:") else {
        if stored.starts_with("local-aead:v1:") {
            return unprotect_secret_with_local_key(stored);
        }
        return Ok(stored.to_owned());
    };
    let mut encrypted = hex::decode(encoded).context("stored DPAPI credential is malformed")?;
    let input = CRYPT_INTEGER_BLOB {
        cbData: encrypted.len() as u32,
        pbData: encrypted.as_mut_ptr(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    let unprotected = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if unprotected == 0 {
        bail!(
            "CREDENTIAL_UNPROTECTION_FAILED: the current Windows user cannot decrypt the secret: {}",
            std::io::Error::last_os_error()
        );
    }
    let bytes = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) };
    let bytes = bytes.to_vec();
    unsafe { LocalFree(output.pbData.cast()) };
    String::from_utf8(bytes).context("stored credential is not UTF-8")
}

fn protect_secret_with_local_key(secret: &str) -> Result<String> {
    use ring::{
        aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
        rand::{SecureRandom, SystemRandom},
    };
    let key = local_credential_key()?;
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &key)
            .map_err(|_| anyhow!("CREDENTIAL_PROTECTION_FAILED: invalid local key"))?,
    );
    let mut nonce = [0_u8; 12];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| anyhow!("CREDENTIAL_PROTECTION_FAILED: random nonce unavailable"))?;
    let mut encrypted = secret.as_bytes().to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::empty(),
        &mut encrypted,
    )
    .map_err(|_| anyhow!("CREDENTIAL_PROTECTION_FAILED: local encryption failed"))?;
    Ok(format!(
        "local-aead:v1:{}:{}",
        hex::encode(nonce),
        hex::encode(encrypted)
    ))
}

fn is_protected_secret(stored: &str) -> bool {
    stored.starts_with("dpapi:v1:")
        || stored.starts_with("local-aead:v1:")
        || stored.starts_with("portable-test:v1:")
}

fn unprotect_secret_with_local_key(stored: &str) -> Result<String> {
    use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    let payload = stored
        .strip_prefix("local-aead:v1:")
        .ok_or_else(|| anyhow!("stored local credential has an invalid prefix"))?;
    let (nonce, encrypted) = payload
        .split_once(':')
        .ok_or_else(|| anyhow!("stored local credential is malformed"))?;
    let nonce: [u8; 12] = hex::decode(nonce)?
        .try_into()
        .map_err(|_| anyhow!("stored local credential nonce is malformed"))?;
    let mut encrypted = hex::decode(encrypted)?;
    let key = local_credential_key()?;
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &key)
            .map_err(|_| anyhow!("CREDENTIAL_UNPROTECTION_FAILED: invalid local key"))?,
    );
    let plaintext = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::empty(),
            &mut encrypted,
        )
        .map_err(|_| anyhow!("CREDENTIAL_UNPROTECTION_FAILED: local authentication failed"))?;
    String::from_utf8(plaintext.to_vec()).context("stored credential is not UTF-8")
}

fn local_credential_key() -> Result<[u8; 32]> {
    use ring::rand::{SecureRandom, SystemRandom};
    use std::{fs::OpenOptions, io::Write};
    let path = local_credential_key_path();
    let root = path
        .parent()
        .ok_or_else(|| anyhow!("local credential key path has no parent"))?
        .to_path_buf();
    if let Ok(bytes) = fs::read(&path) {
        restrict_local_key_acl(&path)?;
        return bytes
            .try_into()
            .map_err(|_| anyhow!("local credential key has an invalid length"));
    }
    fs::create_dir_all(&root)?;
    let mut key = [0_u8; 32];
    SystemRandom::new()
        .fill(&mut key)
        .map_err(|_| anyhow!("CREDENTIAL_PROTECTION_FAILED: random key unavailable"))?;
    match OpenOptions::new().write(true).create_new(true).open(&path) {
        Ok(mut file) => {
            file.write_all(&key)?;
            file.sync_all()?;
            restrict_local_key_acl(&path)?;
            Ok(key)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let bytes = fs::read(&path)?;
            restrict_local_key_acl(&path)?;
            bytes
                .try_into()
                .map_err(|_| anyhow!("local credential key has an invalid length"))
        }
        Err(error) => Err(error.into()),
    }
}

fn local_credential_key_path() -> PathBuf {
    if let Some(path) = std::env::var_os("WINBRANCH_CREDENTIAL_KEY_PATH") {
        return PathBuf::from(path);
    }
    #[cfg(test)]
    {
        std::env::temp_dir()
            .join("winbranch-tests")
            .join(std::process::id().to_string())
            .join("credential.key")
    }
    #[cfg(not(test))]
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("WinBranch")
        .join("credential.key")
}

#[cfg(windows)]
fn restrict_local_key_acl(path: &Path) -> Result<()> {
    if std::env::var_os("WINBRANCH_CREDENTIAL_KEY_PATH").is_some() || cfg!(test) {
        return Ok(());
    }
    let username = std::env::var("USERNAME").context("USERNAME is unavailable")?;
    let principal = std::env::var("USERDOMAIN")
        .map(|domain| format!("{domain}\\{username}"))
        .unwrap_or(username);
    let grant = format!("{principal}:(R,W)");
    let status = std::process::Command::new("icacls.exe")
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &grant, "/c"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()?;
    if !status.success() {
        bail!("CREDENTIAL_PROTECTION_FAILED: cannot restrict local key ACL");
    }
    Ok(())
}

#[cfg(not(windows))]
fn restrict_local_key_acl(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(not(windows))]
fn protect_secret(secret: &str) -> Result<String> {
    Ok(format!("portable-test:v1:{}", hex::encode(secret)))
}

#[cfg(not(windows))]
fn unprotect_secret(stored: &str) -> Result<String> {
    let Some(encoded) = stored.strip_prefix("portable-test:v1:") else {
        return Ok(stored.to_owned());
    };
    String::from_utf8(hex::decode(encoded)?).map_err(Into::into)
}

#[cfg(test)]
mod credential_protection_tests {
    use super::*;

    #[test]
    fn protected_secret_is_not_plaintext_and_round_trips_for_the_current_user() {
        let secret = "credential-canary-Wb!123456789";
        let protected = protect_secret(secret).unwrap();
        assert!(!protected.contains(secret));
        assert_eq!(unprotect_secret(&protected).unwrap(), secret);
    }
}
