//! Cedar policies for certificate use (ADR 5).
//!
//! [`PolicyEngine`] holds a policy set that was validated, in strict mode,
//! against the schema in `policy/sinete.cedarschema`, and answers one
//! question: may this user use this certificate for this action, in this
//! context? The answer is deny unless a `permit` matches and no `forbid`
//! does. Any evaluation error also yields deny, so a `forbid` that fails to
//! evaluate can never let a request through.
//!
//! Policies carry their name in an `@id("...")` annotation; the reasons of a
//! [`Decision`] use those names.

use std::collections::HashSet;
use std::str::FromStr;

use cedar_policy::{
    Authorizer, Context, Decision as CedarDecision, Entities, Entity, EntityId, EntityTypeName,
    EntityUid, PolicyId, PolicySet, Request, Schema, ValidationMode, Validator,
};
use serde_json::{Value, json};

/// The Cedar schema every policy is validated against.
pub const SCHEMA: &str = include_str!("../policy/sinete.cedarschema");

/// Example policies shipped with the documentation and used in tests.
pub const EXAMPLE_POLICIES: &str = include_str!("../policy/examples/fiscal.cedar");

/// What a certificate is used for. Each maps to a Cedar action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    /// TLS client authentication to a portal (proxy mode).
    TlsClientAuth,
    /// A signature requested through the virtual token (KSP, PKCS#11).
    TokenSign,
    /// A document signature (`PAdES`, `XAdES`, NF-e).
    DocumentSign,
}

impl Action {
    /// Every action.
    pub const ALL: [Self; 3] = [Self::TlsClientAuth, Self::TokenSign, Self::DocumentSign];

    /// The Cedar action id.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TlsClientAuth => "tls_client_auth",
            Self::TokenSign => "token_sign",
            Self::DocumentSign => "document_sign",
        }
    }
}

/// Local time in the organization's time zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalTime {
    /// ISO weekday, 1 (Monday) to 7 (Sunday).
    pub weekday: u8,
    /// Hour, 0 to 23.
    pub hour: u8,
}

/// How the user logged in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthContext {
    /// Login method, such as `passkey` or `oidc`.
    pub method: String,
    /// Whether the login proved a second factor.
    pub mfa: bool,
    /// Minutes since the user last authenticated.
    pub age_minutes: u32,
}

/// The device the request comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceContext {
    /// Device id.
    pub id: String,
    /// Whether the device proved its identity with a hardware-backed key.
    pub attested: bool,
}

/// The calling program, in token mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessContext {
    /// Authenticode subject of the executable.
    pub publisher: String,
}

/// The request context, as the schema's `UseContext`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UseContext {
    /// Application id, such as `br/ecac`.
    pub app: String,
    /// Local time in the organization's time zone.
    pub local_time: LocalTime,
    /// Login facts.
    pub auth: AuthContext,
    /// Device facts.
    pub device: DeviceContext,
    /// ISO 3166-1 alpha-2 code of the source address, empty when unknown.
    pub source_country: String,
    /// The calling program, token mode only.
    pub process: Option<ProcessContext>,
}

/// One authorization question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UseRequest {
    /// User id.
    pub user: String,
    /// Groups the user belongs to.
    pub user_groups: Vec<String>,
    /// Certificate id.
    pub certificate: String,
    /// Certificate groups the certificate belongs to.
    pub certificate_groups: Vec<String>,
    /// What the certificate would be used for.
    pub action: Action,
    /// The context.
    pub context: UseContext,
}

/// The answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// A `permit` matched and no `forbid` did.
    Allow {
        /// Ids of the permitting policies.
        policies: Vec<String>,
    },
    /// No `permit` matched, a `forbid` matched, or evaluation failed.
    Deny {
        /// Ids of the forbidding policies (empty for the default deny).
        policies: Vec<String>,
        /// Whether any policy failed to evaluate.
        errors: bool,
    },
}

impl Decision {
    /// Whether the request is allowed.
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }

    /// The policy ids that determined the decision.
    #[must_use]
    pub fn policies(&self) -> &[String] {
        match self {
            Self::Allow { policies } | Self::Deny { policies, .. } => policies,
        }
    }
}

/// Why policies could not be loaded or a request could not be built.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PolicyError {
    /// The schema does not parse (a bug in this crate).
    #[error("invalid schema: {0}")]
    Schema(String),
    /// The policy text does not parse.
    #[error("policy syntax error: {0}")]
    Parse(String),
    /// Policies use templates, which are not supported yet.
    #[error("policy templates are not supported")]
    Templates,
    /// Two policies have the same `@id`.
    #[error("duplicate policy id {0}")]
    DuplicateId(String),
    /// The policies do not validate against the schema.
    #[error("policies do not validate: {}", .0.join("; "))]
    Invalid(Vec<String>),
    /// The request does not conform to the schema.
    #[error("invalid request: {0}")]
    Request(String),
    /// A policy of a rule is not named after the rule.
    #[error("policy {0} is not named after its rule")]
    RuleId(String),
}

/// Checks that `cedar` is a valid rule named `rule_id`: it validates on its
/// own, and every policy in it carries an `@id` equal to `rule_id` or
/// starting with `rule_id/`. Rules named this way can be combined into one
/// policy set without clashing ids, and a denial names the rule.
///
/// # Errors
///
/// As [`PolicyEngine::new`], or [`PolicyError::RuleId`].
pub fn validate_rule(rule_id: &str, cedar: &str) -> Result<(), PolicyError> {
    if rule_id.is_empty() || rule_id.contains('/') {
        return Err(PolicyError::RuleId(rule_id.to_owned()));
    }
    PolicyEngine::new(cedar)?;
    let parsed = PolicySet::from_str(cedar).map_err(|e| PolicyError::Parse(e.to_string()))?;
    for policy in parsed.policies() {
        let named = policy.annotation("id").is_some_and(|id| {
            id == rule_id
                || id
                    .strip_prefix(rule_id)
                    .is_some_and(|rest| rest.len() > 1 && rest.starts_with('/'))
        });
        if !named {
            return Err(PolicyError::RuleId(
                policy.annotation("id").unwrap_or("(none)").to_owned(),
            ));
        }
    }
    Ok(())
}

/// Validated policies, ready to evaluate requests. Deny by default.
#[derive(Debug)]
pub struct PolicyEngine {
    schema: Schema,
    policies: PolicySet,
    authorizer: Authorizer,
}

impl PolicyEngine {
    /// Parses `policies` (Cedar text) and validates them against [`SCHEMA`]
    /// in strict mode. An empty text yields an engine that denies everything.
    ///
    /// # Errors
    ///
    /// Fails on syntax errors, templates, duplicate ids or any validation
    /// error; a policy set that fails is never partially loaded.
    pub fn new(policies: &str) -> Result<Self, PolicyError> {
        let schema = schema()?;
        let parsed =
            PolicySet::from_str(policies).map_err(|e| PolicyError::Parse(e.to_string()))?;
        if parsed.templates().next().is_some() {
            return Err(PolicyError::Templates);
        }
        let mut named = PolicySet::new();
        for policy in parsed.policies() {
            let renamed = match policy.annotation("id") {
                Some(id) => policy.new_id(PolicyId::new(id)),
                None => policy.clone(),
            };
            let id = renamed.id().to_string();
            named
                .add(renamed)
                .map_err(|_| PolicyError::DuplicateId(id))?;
        }
        let result = Validator::new(schema.clone()).validate(&named, ValidationMode::Strict);
        if !result.validation_passed() {
            return Err(PolicyError::Invalid(
                result
                    .validation_errors()
                    .map(ToString::to_string)
                    .collect(),
            ));
        }
        Ok(Self {
            schema,
            policies: named,
            authorizer: Authorizer::new(),
        })
    }

    /// Number of loaded policies.
    #[must_use]
    pub fn len(&self) -> usize {
        self.policies.policies().count()
    }

    /// Whether no policy is loaded (everything is denied).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Evaluates a request.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Request`] if the request cannot be expressed in the
    /// schema (for example an id that is not a valid entity id). Callers
    /// must treat an error as a denial.
    pub fn evaluate(&self, req: &UseRequest) -> Result<Decision, PolicyError> {
        let principal = uid("User", &req.user)?;
        let resource = uid("Certificate", &req.certificate)?;
        let action = uid("Action", req.action.name())?;

        let mut entities = Vec::new();
        let mut groups = HashSet::new();
        for g in &req.user_groups {
            let g = uid("Group", g)?;
            entities.push(Entity::new_no_attrs(g.clone(), HashSet::new()));
            groups.insert(g);
        }
        entities.push(Entity::new_no_attrs(principal.clone(), groups));
        let mut cert_groups = HashSet::new();
        for g in &req.certificate_groups {
            let g = uid("CertGroup", g)?;
            entities.push(Entity::new_no_attrs(g.clone(), HashSet::new()));
            cert_groups.insert(g);
        }
        entities.push(Entity::new_no_attrs(resource.clone(), cert_groups));
        entities.push(Entity::new_no_attrs(
            uid("App", &req.context.app)?,
            HashSet::new(),
        ));
        entities.push(Entity::new_no_attrs(
            uid("Device", &req.context.device.id)?,
            HashSet::new(),
        ));
        dedup(&mut entities);
        let entities = Entities::from_entities(entities, Some(&self.schema))
            .map_err(|e| PolicyError::Request(e.to_string()))?;

        let context =
            Context::from_json_value(context_json(&req.context), Some((&self.schema, &action)))
                .map_err(|e| PolicyError::Request(e.to_string()))?;
        let request = Request::new(principal, action, resource, context, Some(&self.schema))
            .map_err(|e| PolicyError::Request(e.to_string()))?;

        let response = self
            .authorizer
            .is_authorized(&request, &self.policies, &entities);
        let diagnostics = response.diagnostics();
        let policies = diagnostics.reason().map(ToString::to_string).collect();
        let errors = diagnostics.errors().next().is_some();
        Ok(match response.decision() {
            CedarDecision::Allow if !errors => Decision::Allow { policies },
            CedarDecision::Allow => Decision::Deny {
                policies: Vec::new(),
                errors,
            },
            CedarDecision::Deny => Decision::Deny { policies, errors },
        })
    }

    /// Evaluates a request and folds every failure into a denial.
    #[must_use]
    pub fn decide(&self, req: &UseRequest) -> Decision {
        self.evaluate(req).unwrap_or(Decision::Deny {
            policies: Vec::new(),
            errors: true,
        })
    }
}

fn schema() -> Result<Schema, PolicyError> {
    Schema::from_cedarschema_str(SCHEMA)
        .map(|(schema, _warnings)| schema)
        .map_err(|e| PolicyError::Schema(e.to_string()))
}

fn uid(type_name: &str, id: &str) -> Result<EntityUid, PolicyError> {
    if id.is_empty() {
        return Err(PolicyError::Request(format!("empty {type_name} id")));
    }
    let ty =
        EntityTypeName::from_str(type_name).map_err(|e| PolicyError::Request(e.to_string()))?;
    Ok(EntityUid::from_type_name_and_id(ty, EntityId::new(id)))
}

/// A user may list the same group twice; Cedar rejects duplicate entities.
fn dedup(entities: &mut Vec<Entity>) {
    let mut seen = HashSet::new();
    entities.retain(|e| seen.insert(e.uid()));
}

fn context_json(ctx: &UseContext) -> Value {
    let mut value = json!({
        "app": { "__entity": { "type": "App", "id": ctx.app } },
        "local_time": {
            "weekday": ctx.local_time.weekday,
            "hour": ctx.local_time.hour,
        },
        "auth": {
            "method": ctx.auth.method,
            "mfa": ctx.auth.mfa,
            "age_minutes": ctx.auth.age_minutes,
        },
        "device": {
            "id": { "__entity": { "type": "Device", "id": ctx.device.id } },
            "attested": ctx.device.attested,
        },
        "source_country": ctx.source_country,
    });
    if let (Some(process), Some(map)) = (&ctx.process, value.as_object_mut()) {
        map.insert(
            "process".to_owned(),
            json!({ "publisher": process.publisher }),
        );
    }
    value
}

#[cfg(test)]
mod rule_tests {
    use super::*;

    #[test]
    fn rules_must_name_their_policies() {
        let ok = r#"@id("fiscal") permit(principal, action, resource);
                    @id("fiscal/night") forbid(principal, action, resource);"#;
        validate_rule("fiscal", ok).unwrap();
        for bad in [
            "permit(principal, action, resource);",
            r#"@id("other") permit(principal, action, resource);"#,
            r#"@id("fiscalx") permit(principal, action, resource);"#,
            r#"@id("fiscal/") permit(principal, action, resource);"#,
        ] {
            assert!(matches!(
                validate_rule("fiscal", bad),
                Err(PolicyError::RuleId(_))
            ));
        }
        assert!(validate_rule("a/b", ok).is_err());
        assert!(validate_rule("fiscal", "permit(").is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> UseRequest {
        UseRequest {
            user: "maria".into(),
            user_groups: vec!["fiscal".into()],
            certificate: "cert-1".into(),
            certificate_groups: vec!["company".into()],
            action: Action::TlsClientAuth,
            context: UseContext {
                app: "br/ecac".into(),
                // Wednesday 10:00
                local_time: LocalTime {
                    weekday: 3,
                    hour: 10,
                },
                auth: AuthContext {
                    method: "passkey".into(),
                    mfa: true,
                    age_minutes: 5,
                },
                device: DeviceContext {
                    id: "dev-1".into(),
                    attested: true,
                },
                source_country: "BR".into(),
                process: None,
            },
        }
    }

    fn engine() -> PolicyEngine {
        PolicyEngine::new(EXAMPLE_POLICIES).unwrap()
    }

    fn denied(req: &UseRequest) -> bool {
        !engine().decide(req).is_allowed()
    }

    #[test]
    fn schema_and_examples_validate() {
        assert_eq!(engine().len(), 2);
    }

    #[test]
    fn fiscal_on_ecac_in_business_hours_is_allowed() {
        assert_eq!(
            engine().decide(&request()),
            Decision::Allow {
                policies: vec!["fiscal-ecac-business-hours".into()]
            }
        );
    }

    #[test]
    fn business_hours_boundaries() {
        for (weekday, hour, allowed) in [
            (1, 8, true),
            (5, 18, true),
            (1, 7, false),
            (5, 19, false),
            (6, 10, false),
            (7, 10, false),
        ] {
            let mut req = request();
            req.context.local_time = LocalTime { weekday, hour };
            assert_eq!(!denied(&req), allowed, "weekday {weekday} hour {hour}");
        }
    }

    #[test]
    fn without_mfa_is_denied() {
        let mut req = request();
        req.context.auth.mfa = false;
        assert!(denied(&req));
    }

    #[test]
    fn other_app_action_group_or_certificate_is_denied() {
        let mut req = request();
        req.context.app = "br/esocial".into();
        assert!(denied(&req));

        let mut req = request();
        req.action = Action::DocumentSign;
        assert!(denied(&req));

        let mut req = request();
        req.user_groups = vec!["sales".into()];
        assert!(denied(&req));

        let mut req = request();
        req.certificate_groups = vec!["personal".into()];
        assert!(denied(&req));
    }

    #[test]
    fn outside_brazil_is_forbidden_even_when_permitted() {
        for country in ["US", "", "br"] {
            let mut req = request();
            req.context.source_country = country.into();
            let d = engine().decide(&req);
            assert_eq!(
                d,
                Decision::Deny {
                    policies: vec!["forbid-outside-br".into()],
                    errors: false
                },
                "{country:?}"
            );
        }
    }

    #[test]
    fn no_policies_denies_everything() {
        let engine = PolicyEngine::new("").unwrap();
        assert!(engine.is_empty());
        assert!(!engine.decide(&request()).is_allowed());
    }

    #[test]
    fn invalid_policies_are_rejected() {
        // Unknown attribute.
        assert!(matches!(
            PolicyEngine::new("permit(principal, action, resource) when { context.weekday == 1 };"),
            Err(PolicyError::Invalid(_))
        ));
        // Unknown entity type.
        assert!(matches!(
            PolicyEngine::new(r#"permit(principal in Team::"x", action, resource);"#),
            Err(PolicyError::Invalid(_))
        ));
        // Type error.
        assert!(matches!(
            PolicyEngine::new(
                r#"permit(principal, action, resource) when { context.auth.mfa == "yes" };"#
            ),
            Err(PolicyError::Invalid(_))
        ));
        // Syntax error.
        assert!(matches!(
            PolicyEngine::new("permit(principal"),
            Err(PolicyError::Parse(_))
        ));
        // Optional attribute used without a `has` check.
        assert!(matches!(
            PolicyEngine::new(
                r#"permit(principal, action == Action::"token_sign", resource)
                   when { context.process.publisher == "ACME" };"#
            ),
            Err(PolicyError::Invalid(_))
        ));
        // Templates.
        assert!(matches!(
            PolicyEngine::new("permit(principal == ?principal, action, resource);"),
            Err(PolicyError::Templates)
        ));
        // Duplicate ids.
        assert!(matches!(
            PolicyEngine::new(
                r#"@id("a") permit(principal, action, resource);
                   @id("a") forbid(principal, action, resource);"#
            ),
            Err(PolicyError::DuplicateId(_))
        ));
    }

    #[test]
    fn process_publisher_is_available_in_token_mode() {
        let engine = PolicyEngine::new(
            r#"@id("signed-erp")
               permit(principal, action == Action::"token_sign", resource)
               when { context has process && context.process.publisher == "ACME Software Ltda" };"#,
        )
        .unwrap();
        let mut req = request();
        req.action = Action::TokenSign;
        assert!(!engine.decide(&req).is_allowed());
        req.context.process = Some(ProcessContext {
            publisher: "ACME Software Ltda".into(),
        });
        assert!(engine.decide(&req).is_allowed());
        req.context.process = Some(ProcessContext {
            publisher: "Evil Corp".into(),
        });
        assert!(!engine.decide(&req).is_allowed());
    }

    #[test]
    fn evaluation_error_in_forbid_denies() {
        // The forbid overflows and errors; Cedar would skip it and let the
        // permit through. The engine must deny instead.
        let engine = PolicyEngine::new(
            r#"@id("all") permit(principal, action, resource);
               @id("boom") forbid(principal, action, resource)
               when { context.auth.age_minutes * 9223372036854775807 > 0 };"#,
        )
        .unwrap();
        let d = engine.decide(&request());
        assert!(!d.is_allowed());
        assert!(matches!(d, Decision::Deny { errors: true, .. }));
    }

    #[test]
    fn device_attestation_is_available() {
        let engine = PolicyEngine::new(
            r#"@id("attested") permit(principal, action, resource)
               when { context.device.attested };"#,
        )
        .unwrap();
        let mut req = request();
        assert!(engine.decide(&req).is_allowed());
        req.context.device.attested = false;
        assert!(!engine.decide(&req).is_allowed());
    }

    #[test]
    fn empty_ids_are_rejected() {
        let mut req = request();
        req.user = String::new();
        assert!(engine().evaluate(&req).is_err());
        assert!(!engine().decide(&req).is_allowed());
    }

    #[test]
    fn duplicate_groups_are_accepted() {
        let mut req = request();
        req.user_groups = vec!["fiscal".into(), "fiscal".into()];
        assert!(engine().decide(&req).is_allowed());
    }
}
