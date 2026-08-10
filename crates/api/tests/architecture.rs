use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

#[test]
fn api_and_admin_dependencies_preserve_the_primary_boundary() {
    let root = workspace();
    let api = fs::read_to_string(root.join("crates/api/Cargo.toml")).unwrap();
    let api_production = api.split("[dev-dependencies]").next().unwrap();
    for forbidden in [
        "winbranch-state",
        "winbranch-orchestrator",
        "winbranch-hypervisor",
        "winbranch-vbox-backend",
        "winbranch-vbox",
    ] {
        assert!(
            !api_production.contains(forbidden),
            "API adapter must not depend on {forbidden}"
        );
    }
    assert!(api_production.contains("winbranch-application.workspace = true"));

    let admin = fs::read_to_string(root.join("crates/admin-cli/Cargo.toml")).unwrap();
    for forbidden in [
        "winbranch-application",
        "winbranch-domain",
        "winbranch-state",
        "winbranch-orchestrator",
        "winbranch-hypervisor",
        "winbranch-vbox",
    ] {
        assert!(
            !admin.contains(forbidden),
            "admin CLI must not depend on {forbidden}"
        );
    }
}

#[test]
fn shipped_workspace_has_only_api_and_admin_product_entrypoints() {
    let root = workspace();
    let manifest = fs::read_to_string(root.join("Cargo.toml")).unwrap();
    assert!(!manifest.contains("\"crates/cli\""));
    assert!(!root.join("crates/cli/Cargo.toml").exists());
    let command = fs::read_to_string(root.join("crates/application/src/command.rs")).unwrap();
    assert!(!command.contains("clap::"));
    assert!(!command.contains("feature = \"cli\""));
}

#[test]
fn openapi_has_typed_families_and_no_generic_command_tunnel() {
    let contract = winbranch_api::openapi_v1();
    let paths = contract["paths"].as_object().unwrap();
    assert!(paths.len() >= 90);
    assert!(!paths.keys().any(|path| path.contains("commands")));
    for required in [
        "/v1/projects",
        "/v1/operations/{id}/stream",
        "/v1/projects/{project}/branches:clone",
        "/v1/projects/{project}/branches/{branch}/snapshots/tree",
        "/v1/projects/{project}/branches/{branch}/files:push-plan",
        "/v1/projects/{project}/branches/{branch}/payloads:stage",
        "/v1/projects/{project}/branches/{branch}/payloads/{id}:run-plan",
        "/admin/v1/shutdown",
    ] {
        assert!(paths.contains_key(required), "missing {required}");
    }

    for (path, item) in paths {
        let item = item.as_object().unwrap();
        let parameter_identity = |parameter: &serde_json::Value| {
            let resolved = parameter
                .get("$ref")
                .and_then(serde_json::Value::as_str)
                .and_then(|reference| reference.rsplit('/').next())
                .map_or(parameter, |name| {
                    &contract["components"]["parameters"][name]
                });
            (
                resolved["name"].as_str().unwrap().to_owned(),
                resolved["in"].as_str().unwrap().to_owned(),
            )
        };
        let path_parameters = item
            .get("parameters")
            .and_then(serde_json::Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let mut path_parameter_ids = HashSet::new();
        for parameter in path_parameters {
            let identity = parameter_identity(parameter);
            assert!(
                path_parameter_ids.insert(identity.clone()),
                "duplicate path-level parameter {identity:?} on {path}"
            );
        }

        let mut remainder = path.as_str();
        while let Some(open) = remainder.find('{') {
            let after_open = &remainder[open + 1..];
            let close = after_open.find('}').expect("unclosed path template");
            let name = &after_open[..close];
            assert!(
                path_parameter_ids.contains(&(name.to_owned(), "path".to_owned())),
                "path template {path} is missing parameter {name}"
            );
            remainder = &after_open[close + 1..];
        }

        for method in ["get", "put", "post", "delete", "patch"] {
            let Some(operation) = item.get(method).and_then(serde_json::Value::as_object) else {
                continue;
            };
            let mut effective = path_parameter_ids.clone();
            for parameter in operation
                .get("parameters")
                .and_then(serde_json::Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or_default()
            {
                let identity = parameter_identity(parameter);
                assert!(
                    effective.insert(identity.clone()),
                    "duplicate parameter {identity:?} on {method} {path}"
                );
            }
        }
    }

    for (path, item) in paths {
        for operation in item.as_object().unwrap().values() {
            let Some(operation) = operation.as_object() else {
                continue;
            };
            if operation["responses"].get("202").is_none() {
                continue;
            }
            let has_idempotency_key =
                operation["parameters"]
                    .as_array()
                    .is_some_and(|parameters| {
                        parameters.iter().any(|parameter| {
                            parameter["$ref"] == "#/components/parameters/IdempotencyKey"
                        })
                    });
            assert!(
                has_idempotency_key,
                "durable mutation {path} must require Idempotency-Key"
            );
        }
    }

    let schemas = contract["components"]["schemas"].as_object().unwrap();
    assert_eq!(
        schemas["CredentialSetRequest"]["properties"]["password"]["writeOnly"],
        true
    );
    assert_eq!(
        schemas["BranchCloneRequest"]["properties"]["mode"]["enum"],
        serde_json::json!(["linked", "full"])
    );
    assert_eq!(
        paths["/v1/projects/{project}/branches/{branch}/payloads/{id}:run"]["post"]["requestBody"]
            ["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/PayloadRunRequest"
    );
    assert_eq!(
        paths["/v1/projects/{project}/branches/{branch}/payloads/{id}:run-plan"]["post"]["responses"]
            ["200"]["$ref"],
        "#/components/responses/Plan"
    );
}

#[test]
fn virtualbox_representation_and_path_conversion_stay_in_adapters() {
    let root = workspace();
    let orchestrator = fs::read_to_string(root.join("crates/orchestrator/src/native.rs")).unwrap();
    assert!(!orchestrator.contains("host_path_for_vbox"));
    assert!(!orchestrator.contains("winbranch_vbox"));
    let application = fs::read_to_string(root.join("crates/application/Cargo.toml")).unwrap();
    assert!(!application.contains("winbranch-vbox"));
    let raw_users = [
        root.join("crates/winbranch-vbox/Cargo.toml"),
        root.join("crates/vbox-backend/Cargo.toml"),
        root.join("crates/orchestrator/Cargo.toml"),
        root.join("crates/application/Cargo.toml"),
    ]
    .into_iter()
    .filter(|manifest| fs::read_to_string(manifest).unwrap().contains("vbox_raw"))
    .collect::<Vec<_>>();
    assert_eq!(
        raw_users,
        vec![root.join("crates/winbranch-vbox/Cargo.toml")]
    );

    for manifest in [
        root.join("crates/api/Cargo.toml"),
        root.join("crates/application/Cargo.toml"),
        root.join("crates/orchestrator/Cargo.toml"),
    ] {
        let production = fs::read_to_string(&manifest).unwrap();
        let production = production.split("[dev-dependencies]").next().unwrap();
        assert!(
            !production.contains("winbranch-vbox-backend"),
            "only the server bootstrap may compose the concrete backend: {}",
            manifest.display()
        );
    }
    let server = fs::read_to_string(root.join("crates/server/Cargo.toml")).unwrap();
    assert!(server.contains("winbranch-vbox-backend.workspace = true"));
    let bootstrap = fs::read_to_string(root.join("crates/server/src/main.rs")).unwrap();
    assert!(bootstrap.contains("Ipv4Addr::LOCALHOST"));
    assert!(!bootstrap.contains("0.0.0.0"));
    assert!(bootstrap.contains("REGISTERED_PROVIDERS"));
    assert!(bootstrap.contains("hypervisor_provider: provider"));
    assert!(
        !bootstrap.contains("backend_factory: winbranch_vbox_backend::connect_default_backend")
    );
}
