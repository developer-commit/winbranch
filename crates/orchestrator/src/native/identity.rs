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
        self.store.save_plaintext_credential(
            GUEST_CREDENTIAL_KIND,
            credential_id,
            username,
            password,
        )?;
        let store_target =
            format!("sqlite:plaintext_credentials/{GUEST_CREDENTIAL_KIND}/{credential_id}");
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
            store_target: format!(
                "sqlite:plaintext_credentials/{GUEST_CREDENTIAL_KIND}/{credential_id}"
            ),
            warning: "This command intentionally reveals a VM administrator password. The password is stored as plaintext in the project SQLite database by explicit product policy; protect the database and do not redirect this output to logs, CI artifacts, or shell history.",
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
            store_target: format!(
                "sqlite:plaintext_credentials/{GUEST_CREDENTIAL_KIND}/{credential_id}"
            ),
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
                format!("sqlite:plaintext_credentials/{GUEST_CREDENTIAL_KIND}/{credential_id}");
            if existing.username.as_deref() != Some(username) {
                self.store.save_plaintext_credential(
                    GUEST_CREDENTIAL_KIND,
                    credential_id,
                    Some(username),
                    &existing.secret,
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
        self.store.save_plaintext_credential(
            GUEST_CREDENTIAL_KIND,
            credential_id,
            Some(username),
            &password,
        )?;
        let store_target =
            format!("sqlite:plaintext_credentials/{GUEST_CREDENTIAL_KIND}/{credential_id}");
        Ok(CredentialReport {
            credential_id: credential_id.to_owned(),
            username: Some(username.to_owned()),
            store_target,
            generated: true,
        })
    }

    pub(crate) fn credential_password(&self, credential_id: &str) -> Result<String> {
        self.store
            .plaintext_credential(GUEST_CREDENTIAL_KIND, credential_id)?
            .map(|credential| credential.secret)
            .ok_or_else(|| {
                anyhow!("credential {credential_id:?} is missing from the project SQLite database")
            })
    }

    pub(super) fn ensure_agent_tcp_token(&self, credential_id: &str) -> Result<String> {
        if let Some(credential) = self
            .store
            .plaintext_credential(AGENT_TCP_CREDENTIAL_KIND, credential_id)?
        {
            return Ok(credential.secret);
        }
        let token = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        self.store.save_plaintext_credential(
            AGENT_TCP_CREDENTIAL_KIND,
            credential_id,
            None,
            &token,
        )?;
        Ok(token)
    }

    pub(super) fn agent_tcp_token(&self, credential_id: &str) -> Result<String> {
        self.store
            .plaintext_credential(AGENT_TCP_CREDENTIAL_KIND, credential_id)?
            .map(|credential| credential.secret)
            .ok_or_else(|| {
                anyhow!(
                    "agent TCP token {credential_id:?} is missing from the project SQLite database"
                )
            })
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
