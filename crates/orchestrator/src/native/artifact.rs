use super::*;

impl NativeOrchestrator {
    pub fn artifact_list(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<ArtifactListReport> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let instances = self.store.branch_instances(project, &branch_id)?;
        let artifacts = self
            .store
            .artifacts(project, &branch_id)?
            .into_iter()
            .map(|artifact| self.artifact_catalog_entry(artifact))
            .collect::<Result<Vec<_>>>()?;
        if instances.is_empty() && artifacts.is_empty() {
            bail!(
                "ARTIFACT_BRANCH_NOT_FOUND: branch {project}/{branch_id} has no instance or legacy artifact history"
            );
        }
        let legacy_unscoped_count = artifacts
            .iter()
            .filter(|entry| entry.record.legacy_unscoped)
            .count();
        Ok(ArtifactListReport {
            schema_version: 1,
            manifest_schema_version: 1,
            project: project.to_owned(),
            branch_id,
            instances,
            artifacts,
            legacy_unscoped_count,
        })
    }

    pub fn artifact_verify(
        &self,
        project: &str,
        artifact_id: &str,
    ) -> Result<ArtifactVerifyReport> {
        let artifact = self.store.artifact(artifact_id)?.ok_or_else(|| {
            anyhow!("ARTIFACT_NOT_FOUND: artifact {artifact_id:?} does not exist")
        })?;
        if artifact.project_id != project {
            bail!(
                "ARTIFACT_PROJECT_MISMATCH: artifact {artifact_id} belongs to project {}",
                artifact.project_id
            );
        }
        let path = self.artifact_record_path(&artifact)?;
        let metadata = fs::metadata(&path).ok();
        let actual_size_bytes = metadata.as_ref().map(fs::Metadata::len);
        let actual_sha256 = metadata
            .as_ref()
            .filter(|metadata| metadata.is_file())
            .map(|_| sha256_file(&path))
            .transpose()?;
        let size_matches = actual_size_bytes == Some(artifact.size_bytes);
        let hash_matches = actual_sha256.as_deref() == Some(artifact.sha256.as_str());
        Ok(ArtifactVerifyReport {
            schema_version: 1,
            project: project.to_owned(),
            artifact: artifact.clone(),
            path,
            present: metadata.is_some(),
            size_matches,
            hash_matches,
            actual_size_bytes,
            actual_sha256,
            verified: size_matches && hash_matches,
            migration_guidance: artifact.legacy_unscoped.then_some(
                "legacy unscoped artifact is read-only; export it to a scoped manifest instead of mutating its catalog row",
            ),
        })
    }

    pub fn artifact_export(
        &self,
        project: &str,
        artifact_id: &str,
        destination: &Path,
    ) -> Result<ArtifactExportReport> {
        let operation_id = self.active_operation_id()?;
        if !destination.is_absolute() {
            bail!("ARTIFACT_EXPORT_PATH_INVALID: --destination must be an absolute directory");
        }
        let verified = self.artifact_verify(project, artifact_id)?;
        if !verified.verified {
            bail!(
                "ARTIFACT_VERIFY_FAILED: artifact {artifact_id} must pass size and SHA-256 verification before export"
            );
        }
        ensure_host_existing_ancestors_no_reparse(destination)?;
        let export_root = destination.join(artifact_id);
        if export_root.exists() {
            bail!(
                "ARTIFACT_EXPORT_CONFLICT: export directory already exists: {}",
                export_root.display()
            );
        }
        fs::create_dir_all(destination)?;
        ensure_host_existing_ancestors_no_reparse(destination)?;
        let partial_root = destination.join(format!(
            ".{artifact_id}.{operation_id}.{}.partial",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir(&partial_root)?;
        let relative = safe_artifact_relative_path(&verified.artifact.relative_path)?;
        let exported_path = export_root.join(&relative);
        let partial_exported_path = partial_root.join(&relative);
        if let Some(parent) = partial_exported_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let partial = artifact_partial_path(&partial_exported_path, &operation_id)?;
        let mut source = fs::File::open(&verified.path)?;
        let mut target = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&partial)?;
        io::copy(&mut source, &mut target)?;
        target.flush()?;
        target.sync_all()?;
        drop(target);
        let copied_hash = sha256_file(&partial)?;
        if copied_hash != verified.artifact.sha256 {
            bail!(
                "ARTIFACT_EXPORT_HASH_MISMATCH: copied payload is quarantined at {}",
                partial.display()
            );
        }
        fs::rename(&partial, &partial_exported_path)?;
        let manifest_path = export_root.join("manifest.json");
        let partial_manifest_path = partial_root.join("manifest.json");
        let manifest = json!({
            "schema_version":1,
            "kind":"winbranch-artifact-export",
            "artifact":verified.artifact,
            "exported_relative_path":path_to_forward_slashes(&relative),
            "sha256":copied_hash,
            "size_bytes":verified.artifact.size_bytes,
            "exported_at":Utc::now(),
        });
        write_json_artifact_atomic(&partial_manifest_path, &manifest, &operation_id)?;
        ensure_host_existing_ancestors_no_reparse(&partial_root)?;
        ensure_host_existing_ancestors_no_reparse(destination)?;
        fs::rename(&partial_root, &export_root)?;
        let receipt = self.store.create_operation_receipt(NewOperationReceipt {
            operation_id: &operation_id,
            outcome: "SUCCEEDED",
            subject_status: "EXPORTED",
            request_hash: &content_hash(&json!({
                "artifact_id":artifact_id,
                "destination":destination,
            }))?,
            plan_hash: None,
            before: &serde_json::to_value(&verified)?,
            after: &manifest,
            changes: &json!({
                "export_root":export_root,
                "exported_path":exported_path,
                "manifest_path":manifest_path,
            }),
            warnings: &json!([]),
            next_actions: &json!([format!(
                "winbranch artifact verify {artifact_id} --project {project}"
            )]),
        })?;
        Ok(ArtifactExportReport {
            schema_version: 1,
            project: project.to_owned(),
            artifact: verified.artifact,
            source_path: verified.path,
            export_root,
            exported_path,
            manifest_path,
            receipt,
        })
    }

    pub fn artifact_prune_plan(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<ArtifactPrunePlan> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let instances = self.store.branch_instances(project, &branch_id)?;
        let artifact_root = self.workspace.join("artifacts");
        let mut roots = instances
            .iter()
            .map(|instance| artifact_root.join(&instance.branch_instance_id))
            .collect::<Vec<_>>();
        roots.push(artifact_root.join(&branch_id));
        roots.sort();
        roots.dedup();
        let indexed_artifacts = self.store.artifacts(project, &branch_id)?;
        if instances.is_empty() && indexed_artifacts.is_empty() {
            bail!(
                "ARTIFACT_BRANCH_NOT_FOUND: branch {project}/{branch_id} has no instance or legacy artifact history"
            );
        }
        let indexed_paths = indexed_artifacts
            .iter()
            .map(|artifact| self.artifact_record_path(artifact))
            .collect::<Result<HashSet<_>>>()?;
        let mut candidates = Vec::new();
        for root in roots {
            collect_artifact_prune_candidates(
                &artifact_root,
                &root,
                &indexed_paths,
                &mut candidates,
            )?;
        }
        candidates.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
        candidates.dedup_by(|left, right| left.absolute_path == right.absolute_path);
        let indexed_artifacts_preserved = indexed_artifacts.len();
        let plan_hash = content_hash(&json!({
            "policy":"artifact-partial-prune-v1",
            "project":project,
            "branch_id":branch_id,
            "candidates":candidates,
            "indexed_artifacts_preserved":indexed_artifacts_preserved,
        }))?;
        Ok(ArtifactPrunePlan {
            schema_version: 1,
            project: project.to_owned(),
            branch_id,
            candidates,
            indexed_artifacts_preserved,
            plan_hash,
        })
    }

    pub fn artifact_prune(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        confirm_plan: &str,
    ) -> Result<ArtifactPruneReport> {
        let operation_id = self.active_operation_id()?;
        let plan = self.artifact_prune_plan(project, requested_branch)?;
        if plan.plan_hash != confirm_plan {
            bail!("PLAN_STALE: expected --confirm-plan {}", plan.plan_hash);
        }
        self.store.append_operation_event(
            &operation_id,
            "INTENT",
            "artifact_prune_plan_verified",
            &serde_json::to_value(&plan)?,
            Some(&plan.plan_hash),
            Some("artifact-prune-intent"),
        )?;
        let artifact_root = self.workspace.join("artifacts");
        let mut removed_files = Vec::new();
        let mut reclaimed_bytes = 0_u64;
        for candidate in &plan.candidates {
            ensure_host_existing_ancestors_no_reparse(&candidate.absolute_path)?;
            let current = artifact_prune_candidate(&artifact_root, &candidate.absolute_path)?
                .ok_or_else(|| anyhow!("PLAN_STALE: prune candidate disappeared"))?;
            if &current != candidate {
                bail!(
                    "PLAN_STALE: prune candidate changed: {}",
                    candidate.absolute_path.display()
                );
            }
            let candidate_hash = content_hash(&serde_json::to_value(candidate)?)?;
            let requested_key = format!("artifact-prune-{candidate_hash}-requested");
            self.store.append_operation_event(
                &operation_id,
                "SIDE_EFFECT_REQUESTED",
                "artifact_prune_file_requested",
                &serde_json::to_value(candidate)?,
                Some(&candidate_hash),
                Some(&requested_key),
            )?;
            fs::remove_file(&candidate.absolute_path)?;
            let observed_key = format!("artifact-prune-{candidate_hash}-observed");
            self.store.append_operation_event(
                &operation_id,
                "SIDE_EFFECT_OBSERVED",
                "artifact_prune_file_observed",
                &json!({
                    "absolute_path":candidate.absolute_path,
                    "removed":!candidate.absolute_path.exists(),
                    "size_bytes":candidate.size_bytes,
                }),
                Some(&candidate_hash),
                Some(&observed_key),
            )?;
            reclaimed_bytes = reclaimed_bytes.saturating_add(candidate.size_bytes);
            removed_files.push(candidate.absolute_path.clone());
        }
        let receipt = self.store.create_operation_receipt(NewOperationReceipt {
            operation_id: &operation_id,
            outcome: "SUCCEEDED",
            subject_status: "PARTIALS_PRUNED",
            request_hash: &content_hash(&serde_json::to_value(&plan)?)?,
            plan_hash: Some(&plan.plan_hash),
            before: &serde_json::to_value(&plan.candidates)?,
            after: &json!({"removed_files":removed_files,"reclaimed_bytes":reclaimed_bytes}),
            changes: &json!({
                "removed_unindexed_partials":removed_files.len(),
                "reclaimed_bytes":reclaimed_bytes,
                "indexed_artifacts_removed":0,
            }),
            warnings: &json!(["indexed artifacts and immutable catalog rows were preserved"]),
            next_actions: &json!([format!(
                "winbranch artifact list --branch {} --project {project}",
                plan.branch_id
            )]),
        })?;
        Ok(ArtifactPruneReport {
            schema_version: 1,
            plan,
            removed_files,
            reclaimed_bytes,
            receipt,
        })
    }

    pub(super) fn artifact_catalog_entry(
        &self,
        artifact: ArtifactRecord,
    ) -> Result<ArtifactCatalogEntry> {
        let expected_path = self.artifact_record_path(&artifact)?;
        Ok(ArtifactCatalogEntry {
            file_present: expected_path.is_file(),
            migration_guidance: artifact.legacy_unscoped.then_some(
                "read-only legacy scope; verify/export is allowed, in-place catalog migration and prune are not",
            ),
            record: artifact,
            expected_path,
        })
    }

    pub(super) fn artifact_record_path(&self, artifact: &ArtifactRecord) -> Result<PathBuf> {
        let relative = safe_artifact_relative_path(&artifact.relative_path)?;
        if artifact.legacy_unscoped {
            return Ok(self
                .workspace
                .join("artifacts")
                .join(&artifact.branch_id)
                .join(relative));
        }
        let instance = artifact.branch_instance_id.as_deref().ok_or_else(|| {
            anyhow!("ARTIFACT_SCOPE_INVALID: scoped artifact omitted branch_instance_id")
        })?;
        let namespace = artifact.provenance_namespace.as_deref().ok_or_else(|| {
            anyhow!("ARTIFACT_SCOPE_INVALID: scoped artifact omitted provenance_namespace")
        })?;
        Ok(self
            .workspace
            .join("artifacts")
            .join(safe_artifact_relative_path(instance)?)
            .join(safe_artifact_relative_path(namespace)?)
            .join(relative))
    }
}
