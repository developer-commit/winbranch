use super::*;

impl NativeOrchestrator {
    pub fn agent_tcp_enable(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        host_port: u16,
        guest_port: u16,
    ) -> Result<AgentTcpTransportReport> {
        self.operation_checkpoint("agent_tcp_enable_preflight")?;
        if host_port < 1024 || guest_port < 49_152 {
            bail!("agent TCP requires an unprivileged host port and a dynamic guest port");
        }
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        self.ensure_branch_materialization_verified(project, &branch_id)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let base = self
            .store
            .native_base(project, &branch.base_id)?
            .ok_or_else(|| anyhow!("branch base {} is missing", branch.base_id))?;
        let base_spec: BaseSpec = serde_json::from_value(base.spec)?;
        let backend = (self.backend_factory)()?;
        self.ensure_branch_running(
            backend.as_ref(),
            &vm_uuid,
            base_spec.timeouts.guest_control_seconds,
            project,
            &branch_id,
            base_spec.resources.max_running_branches,
        )?;
        let credential = self.ensure_credential(
            &base_spec.windows.credential_id,
            &base_spec.windows.username,
        )?;
        let password = self.credential_password(&base_spec.windows.credential_id)?;
        let authentication = GuestAuthentication {
            machine_id: &vm_uuid,
            user: credential
                .username
                .as_deref()
                .unwrap_or(&base_spec.windows.username),
            password: &password,
        };
        let (one_shot_agent, expected_agent_hash) = self.stage_current_agent(
            backend.as_ref(),
            &authentication,
            &base_spec,
            base.spec_source_path.as_deref(),
            Duration::from_secs(300),
        )?;
        self.ensure_current_agent_service(
            backend.as_ref(),
            &authentication,
            &vm_uuid,
            &base_spec.guest_agent.service_name,
            &one_shot_agent,
            &expected_agent_hash,
        )?;

        let token_credential_id = format!("{project}/{branch_id}");
        let token = self.ensure_agent_tcp_token(&token_credential_id)?;
        let token_sha256 = sha256_string(&token);
        let tls_material = ensure_agent_tls_material(&self.workspace, project, &branch_id)?;
        let nat_rule_name = format!("winbranch-agent-{branch_id}");
        let firewall_rule_name = format!("WinBranch-Agent-{branch_id}");

        if let Some(existing) = self.store.branch_agent_transport(project, &branch_id)? {
            if existing.enabled
                && (existing.host_port != host_port || existing.guest_port != guest_port)
            {
                bail!(
                    "DRIFTED: agent TCP transport already owns {}:{} -> guest:{}",
                    existing.host_ip,
                    existing.host_port,
                    existing.guest_port
                );
            }
        } else {
            TcpListener::bind((Ipv4Addr::LOCALHOST, host_port))
                .with_context(|| format!("host TCP port {host_port} is already in use"))?;
        }
        for machine in backend.list_machines()? {
            for rule in backend.nat_redirects(&machine.id)? {
                if rule.host_ip == "127.0.0.1"
                    && rule.host_port == host_port
                    && (machine.id != vm_uuid || rule.name != nat_rule_name)
                {
                    bail!(
                        "host TCP port {host_port} is owned by VirtualBox rule {:?} on VM {}",
                        rule.name,
                        machine.id
                    );
                }
            }
        }
        let staged_ca = format!(r"C:\ProgramData\WinBranch\bootstrap\{branch_id}-agent-ca.der");
        let staged_server_certificate =
            format!(r"C:\ProgramData\WinBranch\bootstrap\{branch_id}-agent-server-cert.der");
        let staged_server_private_key =
            format!(r"C:\ProgramData\WinBranch\bootstrap\{branch_id}-agent-server-key.der");
        for (host, guest) in [
            (tls_material.ca_certificate(), staged_ca.as_str()),
            (
                tls_material.server_certificate(),
                staged_server_certificate.as_str(),
            ),
            (
                tls_material.server_private_key(),
                staged_server_private_key.as_str(),
            ),
        ] {
            copy_to_guest(
                backend.as_ref(),
                &authentication,
                &host_path_for_vbox(&host),
                guest,
                Duration::from_secs(120),
            )?;
        }
        let configured = self.agent_service_call_file(
            backend.as_ref(),
            &authentication,
            "control.tcp.configure",
            json!({
                "guest_port": guest_port,
                "token_sha256": token_sha256,
                "firewall_rule": firewall_rule_name,
                "tls_server_name": tls_material.server_name,
                "staged_ca_certificate_path": staged_ca,
                "staged_server_certificate_path": staged_server_certificate,
                "staged_server_private_key_path": staged_server_private_key,
                "ca_certificate_sha256": tls_material.ca_certificate_sha256,
                "server_certificate_sha256": tls_material.server_certificate_sha256,
                "server_private_key_sha256": tls_material.server_private_key_sha256,
            }),
            Duration::from_secs(120),
        )?;
        let shutdown = self.agent_service_call_file(
            backend.as_ref(),
            &authentication,
            "shutdown",
            Value::Null,
            Duration::from_secs(120),
        )?;
        if !shutdown.changed {
            bail!("agent TCP NAT configuration shutdown was not accepted");
        }
        let powered_off = wait_for_powered_off(
            backend.as_ref(),
            &vm_uuid,
            Duration::from_secs(base_spec.timeouts.guest_control_seconds),
        )?;
        if powered_off.saved {
            bail!("agent TCP NAT configuration reached Saved instead of PoweredOff");
        }
        let rule = NatRedirectRule {
            name: nat_rule_name.clone(),
            protocol: "tcp".to_owned(),
            host_ip: "127.0.0.1".to_owned(),
            host_port,
            guest_ip: String::new(),
            guest_port,
        };
        backend.configure_nat_redirect(&vm_uuid, &rule, true)?;
        self.enforce_host_memory_policy(
            u64::from(base_spec.vm.memory_mb),
            base_spec.resources.min_host_free_after_start_mb,
        )?;
        backend.start_machine(&vm_uuid)?;
        wait_for_guest_additions(
            backend.as_ref(),
            &vm_uuid,
            Duration::from_secs(base_spec.timeouts.guest_control_seconds),
        )?;
        self.store.set_branch_agent_transport(
            project,
            &branch_id,
            true,
            "127.0.0.1",
            host_port,
            guest_port,
            &nat_rule_name,
            &firewall_rule_name,
            &token_credential_id,
            true,
            &tls_material.server_name,
            &tls_material.ca_certificate_sha256,
            &tls_material.client_certificate_sha256,
        )?;
        thread::sleep(Duration::from_secs(2));
        let health = tcp_agent_call(TcpAgentCallRequest {
            host_port,
            token: &token,
            tls_material: &tls_material,
            operation: "health",
            args: Value::Null,
            timeout: Duration::from_secs(30),
            explicit_request_id: None,
            cancel_requested: None,
        })?;
        drop(password);
        drop(token);
        let memory_policy = self.resolved_host_memory_policy(
            u64::from(base_spec.vm.memory_mb),
            base_spec.resources.min_host_free_after_start_mb,
        );
        Ok(AgentTcpTransportReport {
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            enabled: true,
            host_endpoint: format!("127.0.0.1:{host_port}"),
            guest_port,
            nat_rule_name,
            firewall_rule_name,
            token_credential_id,
            encrypted: true,
            tls_server_name: tls_material.server_name,
            ca_certificate_sha256: tls_material.ca_certificate_sha256,
            client_certificate_sha256: tls_material.client_certificate_sha256,
            agent_status: json!({"configuration": configured.data, "health": health.data}),
            warning: "The endpoint is bound to host loopback and protected by branch-owned mutual TLS plus a token. Do not rebind the NAT rule or guest firewall to a LAN address.",
            memory_policy,
        })
    }

    pub fn agent_tcp_status(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<AgentTcpTransportReport> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let transport = self
            .store
            .branch_agent_transport(project, &branch_id)?
            .ok_or_else(|| anyhow!("agent TCP is not configured for branch {branch_id}"))?;
        let agent_status = if transport.enabled {
            let token = self.agent_tcp_token(&transport.token_credential_id)?;
            let tls_material = tls_material_for_transport(&self.workspace, &transport)?;
            let result = tcp_agent_call(TcpAgentCallRequest {
                host_port: transport.host_port,
                token: &token,
                tls_material: &tls_material,
                operation: "control.tcp.status",
                args: Value::Null,
                timeout: Duration::from_secs(30),
                explicit_request_id: None,
                cancel_requested: None,
            });
            drop(token);
            match result {
                Ok(response) => response.data,
                Err(error) => json!({"reachable": false, "error": format!("{error:#}")}),
            }
        } else {
            json!({"reachable": false, "enabled": false})
        };
        let memory_policy = self.memory_policy_for_branch(project, &branch)?;
        Ok(AgentTcpTransportReport {
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            enabled: transport.enabled,
            host_endpoint: format!("{}:{}", transport.host_ip, transport.host_port),
            guest_port: transport.guest_port,
            nat_rule_name: transport.nat_rule_name,
            firewall_rule_name: transport.firewall_rule_name,
            token_credential_id: transport.token_credential_id,
            encrypted: transport.encrypted,
            tls_server_name: transport.tls_server_name,
            ca_certificate_sha256: transport.ca_certificate_sha256,
            client_certificate_sha256: transport.client_certificate_sha256,
            agent_status,
            warning: "The endpoint is host-loopback only and mutual-TLS authenticated. The project-owned NAT/firewall rules and certificate fingerprints must continue to match SQLite state.",
            memory_policy,
        })
    }

    pub fn agent_tcp_disable(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<AgentTcpTransportReport> {
        self.operation_checkpoint("agent_tcp_disable_preflight")?;
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        self.ensure_branch_materialization_verified(project, &branch_id)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        let vm_uuid = branch
            .vm_uuid
            .clone()
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let base = self
            .store
            .native_base(project, &branch.base_id)?
            .ok_or_else(|| anyhow!("branch base {} is missing", branch.base_id))?;
        let base_spec: BaseSpec = serde_json::from_value(base.spec)?;
        let transport = self
            .store
            .branch_agent_transport(project, &branch_id)?
            .ok_or_else(|| anyhow!("agent TCP is not configured for branch {branch_id}"))?;
        let backend = (self.backend_factory)()?;
        let initial_state = backend.machine_state(&vm_uuid)?;
        if !initial_state.running {
            bail!("agent TCP disable requires the branch VM to be Running");
        }
        let token = self.agent_tcp_token(&transport.token_credential_id)?;
        let tls_material = tls_material_for_transport(&self.workspace, &transport)?;
        let disabled = tcp_agent_call(TcpAgentCallRequest {
            host_port: transport.host_port,
            token: &token,
            tls_material: &tls_material,
            operation: "control.tcp.disable",
            args: Value::Null,
            timeout: Duration::from_secs(30),
            explicit_request_id: None,
            cancel_requested: None,
        })?;
        let credential = self.ensure_credential(
            &base_spec.windows.credential_id,
            &base_spec.windows.username,
        )?;
        let password = self.credential_password(&base_spec.windows.credential_id)?;
        let authentication = GuestAuthentication {
            machine_id: &vm_uuid,
            user: credential
                .username
                .as_deref()
                .unwrap_or(&base_spec.windows.username),
            password: &password,
        };
        let shutdown = self.agent_service_call_file(
            backend.as_ref(),
            &authentication,
            "shutdown",
            Value::Null,
            Duration::from_secs(120),
        )?;
        if !shutdown.changed {
            bail!("agent TCP cleanup shutdown was not accepted");
        }
        let powered_off = wait_for_powered_off(
            backend.as_ref(),
            &vm_uuid,
            Duration::from_secs(base_spec.timeouts.guest_control_seconds),
        )?;
        if powered_off.saved {
            bail!("agent TCP cleanup reached Saved instead of PoweredOff");
        }
        let rule = NatRedirectRule {
            name: transport.nat_rule_name.clone(),
            protocol: "tcp".to_owned(),
            host_ip: transport.host_ip.clone(),
            host_port: transport.host_port,
            guest_ip: String::new(),
            guest_port: transport.guest_port,
        };
        backend.configure_nat_redirect(&vm_uuid, &rule, false)?;
        self.store.set_branch_agent_transport(
            project,
            &branch_id,
            false,
            &transport.host_ip,
            transport.host_port,
            transport.guest_port,
            &transport.nat_rule_name,
            &transport.firewall_rule_name,
            &transport.token_credential_id,
            true,
            &transport.tls_server_name,
            &transport.ca_certificate_sha256,
            &transport.client_certificate_sha256,
        )?;
        self.enforce_host_memory_policy(
            u64::from(base_spec.vm.memory_mb),
            base_spec.resources.min_host_free_after_start_mb,
        )?;
        backend.start_machine(&vm_uuid)?;
        wait_for_guest_additions(
            backend.as_ref(),
            &vm_uuid,
            Duration::from_secs(base_spec.timeouts.guest_control_seconds),
        )?;
        drop(password);
        drop(token);
        let memory_policy = self.resolved_host_memory_policy(
            u64::from(base_spec.vm.memory_mb),
            base_spec.resources.min_host_free_after_start_mb,
        );
        Ok(AgentTcpTransportReport {
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            enabled: false,
            host_endpoint: format!("{}:{}", transport.host_ip, transport.host_port),
            guest_port: transport.guest_port,
            nat_rule_name: transport.nat_rule_name,
            firewall_rule_name: transport.firewall_rule_name,
            token_credential_id: transport.token_credential_id,
            encrypted: true,
            tls_server_name: transport.tls_server_name,
            ca_certificate_sha256: transport.ca_certificate_sha256,
            client_certificate_sha256: transport.client_certificate_sha256,
            agent_status: disabled.data,
            warning: "The project-owned guest firewall, guest TLS server keys, and VirtualBox NAT rule were removed through a normal shutdown. Host mTLS material and the SQLite plaintext token remain for idempotent re-enable.",
            memory_policy,
        })
    }

    pub fn agent_tcp_active(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<AgentTcpControlReport> {
        self.agent_tcp_control(project, requested_branch, "control.active", Value::Null)
    }

    /// Read the allowlisted agent diagnostic snapshot over Guest Control.
    /// This deliberately bypasses the optional TCP transport so it remains
    /// usable when diagnosing TLS, NAT, listener, or replay failures.
    pub fn agent_diagnostics(
        &self,
        project: &str,
        requested_branch: Option<&str>,
    ) -> Result<AgentDiagnosticsReport> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let branch = self
            .store
            .native_branch(project, &branch_id)?
            .ok_or_else(|| anyhow!("branch {project}/{branch_id} does not exist"))?;
        let vm_uuid = branch
            .vm_uuid
            .ok_or_else(|| anyhow!("branch VM UUID is missing"))?;
        let base = self
            .store
            .native_base(project, &branch.base_id)?
            .ok_or_else(|| anyhow!("branch base {} is missing", branch.base_id))?;
        let base_spec: BaseSpec = serde_json::from_value(base.spec)?;
        let backend = (self.backend_factory)()?;
        let state = backend.machine_state(&vm_uuid)?;
        if !state.running {
            bail!("agent diagnostics requires the branch VM to be Running");
        }
        let credential = self.ensure_credential(
            &base_spec.windows.credential_id,
            &base_spec.windows.username,
        )?;
        let password = self.credential_password(&base_spec.windows.credential_id)?;
        let authentication = GuestAuthentication {
            machine_id: &vm_uuid,
            user: credential
                .username
                .as_deref()
                .unwrap_or(&base_spec.windows.username),
            password: &password,
        };
        let response = self.agent_service_call_file(
            backend.as_ref(),
            &authentication,
            "service.diagnostics",
            Value::Null,
            Duration::from_secs(120),
        )?;
        drop(password);
        Ok(AgentDiagnosticsReport {
            project: project.to_owned(),
            branch_id,
            vm_uuid,
            data: response.data,
        })
    }

    pub fn agent_tcp_cancel(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        request_id: &str,
    ) -> Result<AgentTcpControlReport> {
        self.operation_checkpoint("agent_tcp_cancel_preflight")?;
        validate_tcp_request_id(request_id)?;
        self.agent_tcp_control(
            project,
            requested_branch,
            "control.cancel",
            json!({"request_id": request_id}),
        )
    }

    pub fn agent_tcp_journal(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        request_id: &str,
    ) -> Result<AgentTcpControlReport> {
        validate_tcp_request_id(request_id)?;
        self.agent_tcp_control(
            project,
            requested_branch,
            "control.journal.status",
            json!({"request_id": request_id}),
        )
    }

    fn agent_tcp_control(
        &self,
        project: &str,
        requested_branch: Option<&str>,
        operation: &str,
        args: Value,
    ) -> Result<AgentTcpControlReport> {
        let branch_id = self.resolve_branch_id(project, requested_branch)?;
        let transport = self
            .store
            .branch_agent_transport(project, &branch_id)?
            .filter(|transport| transport.enabled)
            .ok_or_else(|| anyhow!("agent TCP is not enabled for branch {branch_id}"))?;
        let token = self.agent_tcp_token(&transport.token_credential_id)?;
        let tls_material = tls_material_for_transport(&self.workspace, &transport)?;
        let response = tcp_agent_call(TcpAgentCallRequest {
            host_port: transport.host_port,
            token: &token,
            tls_material: &tls_material,
            operation,
            args,
            timeout: Duration::from_secs(30),
            explicit_request_id: None,
            cancel_requested: None,
        })?;
        drop(token);
        Ok(AgentTcpControlReport {
            project: project.to_owned(),
            branch_id,
            host_endpoint: format!("{}:{}", transport.host_ip, transport.host_port),
            operation: operation.to_owned(),
            data: response.data,
        })
    }
}
