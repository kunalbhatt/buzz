use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::Mutex;

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Principal(String);

impl Principal {
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if value.trim().is_empty() {
            bail!("principal cannot be empty");
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Principal {
    type Error = String;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        Self::new(value).map_err(|error| error.to_string())
    }
}

impl From<Principal> for String {
    fn from(value: Principal) -> Self {
        value.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RealmId(String);

impl RealmId {
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if value.trim().is_empty() {
            bail!("security realm cannot be empty");
        }
        Ok(Self(value))
    }
}

impl TryFrom<String> for RealmId {
    type Error = String;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        Self::new(value).map_err(|error| error.to_string())
    }
}

impl From<RealmId> for String {
    fn from(value: RealmId) -> Self {
        value.0
    }
}

impl std::fmt::Display for RealmId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)
    }
}

/// The paper represents a confidentiality label by its authorized reader set `R(ℓ)`.
/// `Universal` is the realm's `U`; `Explicit` is a concrete subset of `U`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "principals", rename_all = "snake_case")]
pub enum Readers {
    Universal,
    Explicit(BTreeSet<Principal>),
}

impl Readers {
    fn includes(&self, subset: &Self) -> bool {
        match (self, subset) {
            (Self::Universal, _) => true,
            (Self::Explicit(_), Self::Universal) => false,
            (Self::Explicit(superset), Self::Explicit(subset)) => subset.is_subset(superset),
        }
    }

    fn intersection(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Universal, readers) | (readers, Self::Universal) => readers.clone(),
            (Self::Explicit(left), Self::Explicit(right)) => {
                Self::Explicit(left.intersection(right).cloned().collect())
            }
        }
    }

    #[cfg(test)]
    fn union(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Universal, _) | (_, Self::Universal) => Self::Universal,
            (Self::Explicit(left), Self::Explicit(right)) => {
                Self::Explicit(left.union(right).cloned().collect())
            }
        }
    }

    fn summary(&self) -> String {
        match self {
            Self::Universal => "public".to_string(),
            Self::Explicit(readers) => {
                let mut hash = Sha256::new();
                for reader in readers {
                    hash.update(reader.0.as_bytes());
                    hash.update([0]);
                }
                format!(
                    "restricted:{}:{}",
                    readers.len(),
                    hex::encode(&hash.finalize()[..6])
                )
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityLabel {
    pub realm: RealmId,
    pub readers: Readers,
}

impl SecurityLabel {
    pub fn public(realm: RealmId) -> Self {
        Self {
            realm,
            readers: Readers::Universal,
        }
    }

    pub fn restricted(realm: RealmId, readers: BTreeSet<Principal>) -> Self {
        Self {
            realm,
            readers: Readers::Explicit(readers),
        }
    }

    pub fn top(realm: RealmId) -> Self {
        Self::restricted(realm, BTreeSet::new())
    }

    /// Paper § "Labels and ordering":
    ///
    /// `ℓ₁ ⊑ ℓ₂  ⟺  R(ℓ₂) ⊆ R(ℓ₁)`.
    ///
    /// The apparently reversed inclusion is intentional: fewer readers means a more
    /// restrictive label and therefore a higher point in the confidentiality lattice.
    pub fn can_flow_to(&self, destination: &Self) -> bool {
        self.realm == destination.realm && self.readers.includes(&destination.readers)
    }

    /// Paper § "Combining information":
    ///
    /// `R(ℓ₁ ⊔ ℓ₂) = R(ℓ₁) ∩ R(ℓ₂)`.
    ///
    /// A value derived from both inputs may be read only by principals authorized for both.
    pub fn join(&self, other: &Self) -> Result<Self> {
        self.ensure_same_realm(other)?;
        Ok(Self {
            realm: self.realm.clone(),
            readers: self.readers.intersection(&other.readers),
        })
    }

    /// Paper § "Combining information":
    ///
    /// `R(ℓ₁ ⊓ ℓ₂) = R(ℓ₁) ∪ R(ℓ₂)`. This is useful for policy comparison,
    /// but must not label a result that actually depends on both inputs.
    #[cfg(test)]
    pub fn meet(&self, other: &Self) -> Result<Self> {
        self.ensure_same_realm(other)?;
        Ok(Self {
            realm: self.realm.clone(),
            readers: self.readers.union(&other.readers),
        })
    }

    pub fn summary(&self) -> String {
        format!("{}:{}", self.realm, self.readers.summary())
    }

    pub fn fingerprint(&self) -> String {
        let encoded = serde_json::to_vec(self).unwrap_or_default();
        hex::encode(&Sha256::digest(encoded)[..12])
    }

    fn ensure_same_realm(&self, other: &Self) -> Result<()> {
        if self.realm != other.realm {
            bail!(
                "labels belong to different realms ({} and {})",
                self.realm,
                other.realm
            );
        }
        Ok(())
    }
}

/// Audience and context are separate in the paper. Equal reader sets do not merge a DM's
/// history with an unrelated private channel, so context policy is checked independently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum ContextLabel {
    PublicCommunity,
    Conversation(Uuid),
    Owner(Principal),
}

impl ContextLabel {
    pub fn permits_flow_to(&self, destination: &Self) -> bool {
        match (self, destination) {
            (Self::PublicCommunity, _) => true,
            (Self::Conversation(source), Self::Conversation(destination)) => source == destination,
            (Self::Owner(source), Self::Owner(destination)) => source == destination,
            _ => false,
        }
    }

    pub fn summary(&self) -> String {
        match self {
            Self::PublicCommunity => "public-community".to_string(),
            Self::Conversation(id) => format!("conversation:{id}"),
            Self::Owner(_) => "owner-private".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Capability(String);

impl Capability {
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if value.trim().is_empty() {
            bail!("capability cannot be empty");
        }
        Ok(Self(value))
    }
}

impl TryFrom<String> for Capability {
    type Error = String;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        Self::new(value).map_err(|error| error.to_string())
    }
}

impl From<Capability> for String {
    fn from(value: Capability) -> Self {
        value.0
    }
}

impl std::fmt::Display for Capability {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CapabilitySet(BTreeSet<Capability>);

impl CapabilitySet {
    pub fn from_names(names: impl IntoIterator<Item = String>) -> Result<Self> {
        names
            .into_iter()
            .map(Capability::new)
            .collect::<Result<BTreeSet<_>>>()
            .map(Self)
    }

    pub fn intersection(&self, other: &Self) -> Self {
        Self(self.0.intersection(&other.0).cloned().collect())
    }

    pub fn union(&self, other: &Self) -> Self {
        Self(self.0.union(&other.0).cloned().collect())
    }

    pub fn contains(&self, capability: &Capability) -> bool {
        self.0.contains(capability)
    }

    pub fn summary(&self) -> String {
        self.0
            .iter()
            .map(|capability| capability.0.as_str())
            .collect::<Vec<_>>()
            .join(",")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainPolicy {
    pub id: String,
    pub class: String,
    pub audience: SecurityLabel,
    pub context: ContextLabel,
    pub epoch: String,
    pub capabilities: CapabilitySet,
}

impl DomainPolicy {
    /// Constructs the paper's `D = (Audience, Context, Epoch, Capabilities)` and
    /// derives its identity from exactly those four components. Callers cannot
    /// accidentally reuse a worker because only its channel UUID happened to match.
    pub fn new(
        class: impl Into<String>,
        audience: SecurityLabel,
        context: ContextLabel,
        epoch: impl Into<String>,
        capabilities: CapabilitySet,
    ) -> Result<Self> {
        #[derive(Serialize)]
        struct Identity<'a> {
            audience: &'a SecurityLabel,
            context: &'a ContextLabel,
            epoch: &'a str,
            capabilities: &'a CapabilitySet,
        }

        let class = class.into();
        let epoch = epoch.into();
        let encoded = serde_json::to_vec(&Identity {
            audience: &audience,
            context: &context,
            epoch: &epoch,
            capabilities: &capabilities,
        })
        .context("encode IFC execution-domain identity")?;
        let id = format!("ifc:{}", hex::encode(&Sha256::digest(encoded)[..12]));
        Ok(Self {
            id,
            class,
            audience,
            context,
            epoch,
            capabilities,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LabeledResource {
    pub id: String,
    pub label: SecurityLabel,
    pub context: ContextLabel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Rule {
    Read,
    Call,
    Publish,
    Reuse,
}

impl Rule {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Call => "call",
            Self::Publish => "publish",
            Self::Reuse => "reuse",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleDecision {
    pub rule: Rule,
    pub allowed: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReadObservation {
    pub decision: RuleDecision,
    pub state_label: SecurityLabel,
    pub invariant_holds: bool,
    pub violating_resources: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConfinementStatus {
    pub domain: DomainPolicy,
    pub state_label: SecurityLabel,
    pub invariant_holds: bool,
    pub violating_resources: usize,
    pub observed_resources: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwnerGrant {
    pub verified: bool,
    pub owner: Principal,
    pub source_domain: String,
    pub destination_label: String,
    pub destination_context: String,
    pub content_sha256: String,
}

impl OwnerGrant {
    fn authorizes(
        &self,
        source_domain: &str,
        destination: &SecurityLabel,
        destination_context: &ContextLabel,
        content_sha256: &str,
    ) -> bool {
        // Paper § "Declassification": verification is deliberately an input to this
        // evaluator. A production broker must derive `verified` from an owner signature;
        // an agent-controlled JSON field must never be accepted as proof.
        self.verified
            && !self.owner.as_str().is_empty()
            && self.source_domain == source_domain
            && self.destination_label == destination.fingerprint()
            && self.destination_context == destination_context.summary()
            && self.content_sha256 == content_sha256
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    pub bot_capabilities: BTreeSet<String>,
    pub domain_capabilities: BTreeMap<String, BTreeSet<String>>,
    pub requester_capabilities: BTreeMap<String, BTreeSet<String>>,
    pub operation_capabilities: BTreeMap<String, String>,
    pub grants: Vec<OwnerGrant>,
}

impl PolicyConfig {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let bytes =
            std::fs::read(path).with_context(|| format!("read IFC policy {}", path.display()))?;
        serde_json::from_slice(&bytes)
            .with_context(|| format!("parse IFC policy {}", path.display()))
    }

    pub fn effective_capabilities(
        &self,
        domain_class: &str,
        requesters: &BTreeSet<Principal>,
    ) -> Result<CapabilitySet> {
        let bot = CapabilitySet::from_names(self.bot_capabilities.iter().cloned())?;
        let domain = CapabilitySet::from_names(
            self.domain_capabilities
                .get(domain_class)
                .into_iter()
                .flatten()
                .cloned(),
        )?;
        let wildcard = CapabilitySet::from_names(
            self.requester_capabilities
                .get("*")
                .into_iter()
                .flatten()
                .cloned(),
        )?;
        let requester = if requesters.is_empty() {
            wildcard
        } else {
            let mut requesters = requesters.iter();
            let first = requesters
                .next()
                .ok_or_else(|| anyhow!("requester set unexpectedly empty"))?;
            let exact = CapabilitySet::from_names(
                self.requester_capabilities
                    .get(first.as_str())
                    .into_iter()
                    .flatten()
                    .cloned(),
            )?;
            let mut effective = wildcard.union(&exact);
            for requester in requesters {
                let exact = CapabilitySet::from_names(
                    self.requester_capabilities
                        .get(requester.as_str())
                        .into_iter()
                        .flatten()
                        .cloned(),
                )?;
                effective = effective.intersection(&wildcard.union(&exact));
            }
            effective
        };

        // Paper § "Integrity and capabilities":
        // C(turn) = C(bot) ∩ C(requester) ∩ C(domain).
        Ok(bot.intersection(&requester).intersection(&domain))
    }

    fn capability_for_operation(&self, operation: &str) -> Result<Capability> {
        Capability::new(
            self.operation_capabilities
                .get(operation)
                .cloned()
                .unwrap_or_else(|| format!("operation:{operation}")),
        )
    }
}

struct ConfinementLedger {
    domain: DomainPolicy,
    state_label: SecurityLabel,
    resources: BTreeMap<String, LabeledResource>,
}

impl ConfinementLedger {
    fn new(domain: DomainPolicy) -> Self {
        // Paper § "Confinement invariant", base case: a fresh domain begins with only
        // public immutable state. Public is the lattice bottom for this realm.
        let state_label = SecurityLabel::public(domain.audience.realm.clone());
        Self {
            domain,
            state_label,
            resources: BTreeMap::new(),
        }
    }

    fn observe_read(&mut self, resource: LabeledResource) -> ReadObservation {
        let label_allowed = resource.label.can_flow_to(&self.domain.audience);
        let context_allowed = resource.context.permits_flow_to(&self.domain.context);
        let allowed = label_allowed && context_allowed;
        let reason = match (label_allowed, context_allowed) {
            (true, true) => "resource label and context may enter the domain".to_string(),
            (false, true) => "resource reader set excludes part of the domain audience".to_string(),
            (true, false) => "resource belongs to a different execution context".to_string(),
            (false, false) => {
                "resource reader set and execution context are both incompatible".to_string()
            }
        };

        // This is deliberately observational. Even a read that policy would deny is joined
        // into the ledger, allowing log-only mode to show the taint and subsequent invariant
        // failure that enforcement would have prevented.
        self.state_label = self
            .state_label
            .join(&resource.label)
            .unwrap_or_else(|_| SecurityLabel::top(self.domain.audience.realm.clone()));
        self.resources.insert(resource.id.clone(), resource);
        let (invariant_holds, violating_resources) = self.check_invariant();
        ReadObservation {
            decision: RuleDecision {
                rule: Rule::Read,
                allowed,
                reason,
            },
            state_label: self.state_label.clone(),
            invariant_holds,
            violating_resources,
        }
    }

    fn check_invariant(&self) -> (bool, usize) {
        // Paper § "Confinement invariant":
        // ∀x ∈ ReachableState(D), A(D) ⊆ R(x).
        let violations = self
            .resources
            .values()
            .filter(|resource| {
                !resource.label.can_flow_to(&self.domain.audience)
                    || !resource.context.permits_flow_to(&self.domain.context)
            })
            .count();
        (
            violations == 0 && self.state_label.can_flow_to(&self.domain.audience),
            violations,
        )
    }

    fn status(&self) -> ConfinementStatus {
        let (invariant_holds, violating_resources) = self.check_invariant();
        ConfinementStatus {
            domain: self.domain.clone(),
            state_label: self.state_label.clone(),
            invariant_holds,
            violating_resources,
            observed_resources: self.resources.len(),
        }
    }
}

pub struct PolicyMonitor {
    config: PolicyConfig,
    domains: Mutex<HashMap<String, ConfinementLedger>>,
}

impl PolicyMonitor {
    pub fn new(config: PolicyConfig) -> Self {
        Self {
            config,
            domains: Mutex::new(HashMap::new()),
        }
    }

    pub fn effective_capabilities(
        &self,
        domain_class: &str,
        requesters: &BTreeSet<Principal>,
    ) -> Result<CapabilitySet> {
        self.config.effective_capabilities(domain_class, requesters)
    }

    pub fn register_domain(&self, domain: DomainPolicy) -> Result<()> {
        let mut domains = self.lock_domains()?;
        if let Some(existing) = domains.get(&domain.id) {
            if existing.domain != domain {
                bail!("domain ID reused with a different IFC policy");
            }
            return Ok(());
        }
        domains.insert(domain.id.clone(), ConfinementLedger::new(domain));
        Ok(())
    }

    pub fn observe_read(
        &self,
        domain_id: &str,
        resource: LabeledResource,
    ) -> Result<ReadObservation> {
        let mut domains = self.lock_domains()?;
        let ledger = domains
            .get_mut(domain_id)
            .ok_or_else(|| anyhow!("unknown IFC domain {domain_id}"))?;
        Ok(ledger.observe_read(resource))
    }

    pub fn evaluate_call(&self, domain_id: &str, operation: &str) -> Result<RuleDecision> {
        let domains = self.lock_domains()?;
        let domain = &domains
            .get(domain_id)
            .ok_or_else(|| anyhow!("unknown IFC domain {domain_id}"))?
            .domain;
        let required = self.config.capability_for_operation(operation)?;
        let allowed = domain.capabilities.contains(&required);
        Ok(RuleDecision {
            rule: Rule::Call,
            allowed,
            reason: if allowed {
                format!("effective turn capabilities contain {required}")
            } else {
                format!("effective turn capabilities do not contain {required}")
            },
        })
    }

    pub fn evaluate_publish(
        &self,
        domain_id: &str,
        destination: &SecurityLabel,
        destination_context: &ContextLabel,
        content: &[u8],
    ) -> Result<RuleDecision> {
        let domains = self.lock_domains()?;
        let ledger = domains
            .get(domain_id)
            .ok_or_else(|| anyhow!("unknown IFC domain {domain_id}"))?;
        let content_sha256 = hex::encode(Sha256::digest(content));

        // Paper rule `publish(D,y,x)`: normal publication must narrow the audience.
        // In log-only mode we additionally use the observed state taint, so a previously
        // denied read remains visible in the decision instead of being wished away.
        let domain_allows = ledger.domain.audience.can_flow_to(destination);
        let context_allows = ledger.domain.context.permits_flow_to(destination_context);
        let taint_allows = ledger.state_label.can_flow_to(destination);
        let owner_grant = self.config.grants.iter().any(|grant| {
            grant.authorizes(domain_id, destination, destination_context, &content_sha256)
        });
        let allowed = (domain_allows && context_allows && taint_allows) || owner_grant;
        Ok(RuleDecision {
            rule: Rule::Publish,
            allowed,
            reason: if owner_grant {
                "verified owner grant exactly matches content, source, and destination".to_string()
            } else if !domain_allows {
                "destination is broader than the execution-domain audience".to_string()
            } else if !context_allows {
                "destination belongs to a different execution context".to_string()
            } else if !taint_allows {
                "observed reachable state is more restrictive than the destination".to_string()
            } else {
                "destination is no broader than both the domain and observed state".to_string()
            },
        })
    }

    pub fn evaluate_reuse(
        &self,
        existing: &DomainPolicy,
        requested: &DomainPolicy,
    ) -> RuleDecision {
        // Paper rule `reuse(D,e)`: equality includes audience, context, epoch, and
        // capabilities. Matching only a channel UUID is insufficient.
        let allowed = existing == requested;
        RuleDecision {
            rule: Rule::Reuse,
            allowed,
            reason: if allowed {
                "audience, context, membership epoch, and capabilities all match".to_string()
            } else {
                "at least one domain policy component changed".to_string()
            },
        }
    }

    pub fn status(&self, domain_id: &str) -> Result<ConfinementStatus> {
        self.lock_domains()?
            .get(domain_id)
            .map(ConfinementLedger::status)
            .ok_or_else(|| anyhow!("unknown IFC domain {domain_id}"))
    }

    fn lock_domains(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, HashMap<String, ConfinementLedger>>> {
        self.domains
            .lock()
            .map_err(|_| anyhow!("IFC policy monitor lock poisoned"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal(name: &str) -> Principal {
        Principal::new(name).expect("principal")
    }

    fn realm() -> RealmId {
        RealmId::new("community").expect("realm")
    }

    fn label(mask: usize, principals: &[Principal]) -> SecurityLabel {
        if mask == (1 << principals.len()) - 1 {
            return SecurityLabel::public(realm());
        }
        let readers = principals
            .iter()
            .enumerate()
            .filter(|(index, _)| mask & (1 << index) != 0)
            .map(|(_, principal)| principal.clone())
            .collect();
        SecurityLabel::restricted(realm(), readers)
    }

    #[test]
    fn reader_labels_form_a_lattice_for_every_subset_of_a_finite_realm() {
        let principals = [principal("alice"), principal("bob"), principal("carol")];
        let labels = (0..1 << principals.len())
            .map(|mask| label(mask, &principals))
            .collect::<Vec<_>>();

        for a in &labels {
            assert!(a.can_flow_to(a), "reflexivity");
            for b in &labels {
                if a.can_flow_to(b) && b.can_flow_to(a) {
                    assert_eq!(a, b, "antisymmetry");
                }
                let join = a.join(b).expect("same realm");
                assert!(a.can_flow_to(&join));
                assert!(b.can_flow_to(&join));
                let meet = a.meet(b).expect("same realm");
                assert!(meet.can_flow_to(a));
                assert!(meet.can_flow_to(b));
                for c in &labels {
                    if a.can_flow_to(b) && b.can_flow_to(c) {
                        assert!(a.can_flow_to(c), "transitivity");
                    }
                    if a.can_flow_to(c) && b.can_flow_to(c) {
                        assert!(join.can_flow_to(c), "join is least upper bound");
                    }
                    if c.can_flow_to(a) && c.can_flow_to(b) {
                        assert!(c.can_flow_to(&meet), "meet is greatest lower bound");
                    }
                }
            }
        }
    }

    #[test]
    fn admissible_inputs_preserve_confinement_under_arbitrary_joins() {
        let principals = [principal("alice"), principal("bob"), principal("carol")];
        let labels = (0..1 << principals.len())
            .map(|mask| label(mask, &principals))
            .collect::<Vec<_>>();

        for domain in &labels {
            let mut derived = SecurityLabel::public(realm());
            for input in labels.iter().filter(|input| input.can_flow_to(domain)) {
                derived = derived.join(input).expect("same realm");
                assert!(
                    derived.can_flow_to(domain),
                    "the paper's inductive confinement step"
                );
            }
        }
    }

    #[test]
    fn context_policy_keeps_equal_reader_sets_in_different_conversations_separate() {
        let readers = BTreeSet::from([principal("alice"), principal("bob")]);
        let first = LabeledResource {
            id: "dm-one".to_string(),
            label: SecurityLabel::restricted(realm(), readers.clone()),
            context: ContextLabel::Conversation(Uuid::new_v4()),
        };
        let domain = DomainPolicy::new(
            "dm",
            SecurityLabel::restricted(realm(), readers),
            ContextLabel::Conversation(Uuid::new_v4()),
            "1",
            CapabilitySet::default(),
        )
        .expect("domain");
        let domain_id = domain.id.clone();
        let monitor = PolicyMonitor::new(PolicyConfig::default());
        monitor.register_domain(domain).expect("register");
        let observation = monitor.observe_read(&domain_id, first).expect("observe");
        assert!(!observation.decision.allowed);
        assert!(!observation.invariant_holds);
    }

    #[test]
    fn capability_rule_is_exact_three_way_intersection() {
        let config: PolicyConfig = serde_json::from_value(serde_json::json!({
            "bot_capabilities": ["chat", "email.read"],
            "domain_capabilities": {"public": ["chat"], "owner": ["chat", "email.read"]},
            "requester_capabilities": {"alice": ["chat", "email.read"], "mallory": ["chat"]},
            "operation_capabilities": {"email.read": "email.read"}
        }))
        .expect("policy");
        let alice = BTreeSet::from([principal("alice")]);
        let mallory = BTreeSet::from([principal("mallory")]);
        let alice_owner = config
            .effective_capabilities("owner", &alice)
            .expect("capabilities");
        let alice_public = config
            .effective_capabilities("public", &alice)
            .expect("capabilities");
        let mallory_owner = config
            .effective_capabilities("owner", &mallory)
            .expect("capabilities");
        let email = Capability::new("email.read").expect("capability");
        assert!(alice_owner.contains(&email));
        assert!(!alice_public.contains(&email));
        assert!(!mallory_owner.contains(&email));
    }

    #[test]
    fn widening_publication_requires_an_exact_verified_grant() {
        let private = SecurityLabel::restricted(realm(), BTreeSet::from([principal("alice")]));
        let public = SecurityLabel::public(realm());
        let content = b"approved paragraph";
        let grant = OwnerGrant {
            verified: true,
            owner: principal("alice"),
            source_domain: String::new(),
            destination_label: public.fingerprint(),
            destination_context: ContextLabel::PublicCommunity.summary(),
            content_sha256: hex::encode(Sha256::digest(content)),
        };
        let domain = DomainPolicy::new(
            "owner",
            private,
            ContextLabel::Owner(principal("alice")),
            "1",
            CapabilitySet::default(),
        )
        .expect("domain");
        let domain_id = domain.id.clone();
        let mut grant = grant;
        grant.source_domain.clone_from(&domain_id);
        let monitor = PolicyMonitor::new(PolicyConfig {
            grants: vec![grant],
            ..PolicyConfig::default()
        });
        monitor.register_domain(domain).expect("register");

        assert!(
            monitor
                .evaluate_publish(&domain_id, &public, &ContextLabel::PublicCommunity, content,)
                .expect("decision")
                .allowed
        );
        assert!(
            !monitor
                .evaluate_publish(
                    &domain_id,
                    &public,
                    &ContextLabel::PublicCommunity,
                    b"different content",
                )
                .expect("decision")
                .allowed
        );
    }

    #[test]
    fn denied_read_taints_log_only_state_and_blocks_later_publication() {
        let public = SecurityLabel::public(realm());
        let domain = DomainPolicy::new(
            "public",
            public.clone(),
            ContextLabel::PublicCommunity,
            "1",
            CapabilitySet::default(),
        )
        .expect("domain");
        let domain_id = domain.id.clone();
        let monitor = PolicyMonitor::new(PolicyConfig::default());
        monitor.register_domain(domain).expect("register");

        let observation = monitor
            .observe_read(
                &domain_id,
                LabeledResource {
                    id: "alice-email".to_string(),
                    label: SecurityLabel::restricted(realm(), BTreeSet::from([principal("alice")])),
                    context: ContextLabel::Owner(principal("alice")),
                },
            )
            .expect("observe");
        assert!(!observation.decision.allowed);
        assert!(!observation.invariant_holds);

        let publication = monitor
            .evaluate_publish(
                &domain_id,
                &public,
                &ContextLabel::PublicCommunity,
                b"model output influenced by email",
            )
            .expect("publish decision");
        assert!(!publication.allowed);
    }
}
