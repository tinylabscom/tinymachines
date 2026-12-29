//! Host-owned composition of author requests, owner grants, and ceilings.

mod error;

use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU16, NonZeroU32};
use std::path::PathBuf;

use tm_contract::workload::{Endpoint, ResourceRequest};

use crate::config::LoadedWorkload;

pub use error::UngrantedEgress;

/// Grants supplied by the host, never deserialized from workload files.
/// The caller is responsible for establishing the owner's authority.
#[derive(Debug, Default)]
pub struct OwnerGrants {
    /// Exact endpoints the owner grants; an empty set grants none.
    pub egress: BTreeSet<Endpoint>,
}

/// A named restriction supplied by a host authority.
#[derive(Debug, Default)]
pub struct Ceiling {
    /// Authority to report when this ceiling decides a value.
    pub authority: String,
    /// Allowed endpoints, or no additional endpoint restriction if absent.
    pub egress: Option<BTreeSet<Endpoint>>,
    /// Explicitly denied endpoints, independent of the allowlist.
    pub deny_egress: BTreeSet<Endpoint>,
    /// Deny every egress endpoint, regardless of other inputs.
    pub block_network: bool,
    /// Upper bound on CPU count.
    pub max_cpus: Option<NonZeroU16>,
    /// Upper bound on memory in MiB.
    pub max_memory_mib: Option<NonZeroU32>,
}

/// One applicable default supplied by the host, not a grant or a ceiling.
#[derive(Debug)]
pub struct NamedDefaults {
    /// Host-established name of the selected organization, team, or pack.
    pub authority: String,
    /// Values to use only if a higher-priority layer is silent.
    pub resources: ResourceRequest,
}

/// Defaults selected by the host. If more than one team applies, the caller
/// must resolve that choice explicitly before calling the resolver.
#[derive(Debug, Default)]
pub struct ResourceDefaults<'a> {
    /// Lowest-priority defaults from the selected pack, if any.
    pub pack: Option<&'a NamedDefaults>,
    /// Organization defaults.
    pub organization: Option<&'a NamedDefaults>,
    /// Team defaults, below project values.
    pub team: Option<&'a NamedDefaults>,
}

impl ResourceDefaults<'_> {
    fn highest_first(&self) -> impl Iterator<Item = &NamedDefaults> {
        [self.team, self.organization, self.pack]
            .into_iter()
            .flatten()
    }
}

/// The input that decided a policy value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// Explicit project authoring override from the command line.
    CommandLine,
    /// An authored definition or include.
    File(PathBuf),
    /// The independently supplied owner grant.
    OwnerGrant,
    /// A named host-supplied default or restriction.
    Authority(String),
}

/// A resolved value together with the input that selected it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selected<T> {
    /// The selected value.
    pub value: T,
    /// The deciding file or authority.
    pub origin: Origin,
}

/// A resolved sizing request and its independently selected ceiling.
#[derive(Debug, PartialEq, Eq)]
pub struct ResourceDecision<T> {
    /// The authored value or highest-priority available default.
    pub requested: Option<Selected<T>>,
    /// The lowest applicable ceiling, including when no size was requested.
    pub ceiling: Option<Selected<T>>,
}

impl<T: Ord> ResourceDecision<T> {
    /// The requested size limited by its ceiling. A ceiling alone does not
    /// select a size. If the values are equal the request remains the origin.
    pub fn effective(&self) -> Option<&Selected<T>> {
        let request = self.requested.as_ref()?;
        Some(
            self.ceiling
                .as_ref()
                .filter(|limit| limit.value < request.value)
                .unwrap_or(request),
        )
    }
}

/// Resolved policy, not evidence of a launch admission or of backend enforcement.
#[derive(Debug)]
pub struct EffectivePolicy {
    egress: BTreeMap<Endpoint, Selected<bool>>,
    network_block: Option<Origin>,
    cpus: ResourceDecision<NonZeroU16>,
    memory_mib: ResourceDecision<NonZeroU32>,
}

impl EffectivePolicy {
    /// Decisions for requested endpoints. An unlisted endpoint is not allowed.
    pub fn egress_decisions(&self) -> &BTreeMap<Endpoint, Selected<bool>> {
        &self.egress
    }

    /// The source of a blanket network block, if one was declared.
    pub fn network_block(&self) -> Option<&Origin> {
        self.network_block.as_ref()
    }

    /// CPU request, ceiling, and effective size with their origins.
    pub fn cpus(&self) -> &ResourceDecision<NonZeroU16> {
        &self.cpus
    }

    /// Memory request, ceiling, and effective size with their origins.
    pub fn memory_mib(&self) -> &ResourceDecision<NonZeroU32> {
        &self.memory_mib
    }
}

/// Resolve exact egress and select resource sizes without widening host limits.
/// Denies, a network block, or any excluding ceiling remove a request from
/// consideration. A surviving request still needs a separate owner grant.
/// Project values win over team, organization, then pack defaults. The lowest
/// ceiling limits the winner independently of default precedence.
///
/// # Errors
/// Refuses a surviving endpoint request that the owner did not grant.
pub fn resolve(
    workload: &LoadedWorkload,
    owner: &OwnerGrants,
    ceilings: &[Ceiling],
    defaults: &ResourceDefaults<'_>,
) -> Result<EffectivePolicy, UngrantedEgress> {
    let span = tracing::info_span!(
        target: "tinymachine::policy",
        "policy.resolve",
        operation_id = tm_telemetry::next_operation_id(),
        outcome = tracing::field::Empty,
        reason = tracing::field::Empty
    );
    span.in_scope(|| {
        let result = evaluate(workload, owner, ceilings, defaults);
        match &result {
            Ok(_) => {
                span.record("outcome", "ok");
            }
            Err(_) => {
                span.record("outcome", "refused");
                span.record("reason", "missing_owner_grant");
            }
        }
        result
    })
}

fn evaluate(
    workload: &LoadedWorkload,
    owner: &OwnerGrants,
    ceilings: &[Ceiling],
    defaults: &ResourceDefaults<'_>,
) -> Result<EffectivePolicy, UngrantedEgress> {
    let authored = &workload.permissions;
    let network_block = authored
        .block
        .as_ref()
        .map(|file| Origin::File(file.to_owned()))
        .or_else(|| {
            ceilings
                .iter()
                .find(|c| c.block_network)
                .map(|c| Origin::Authority(c.authority.to_owned()))
        });
    let egress = tracing::debug_span!("policy.egress").in_scope(|| {
        let mut egress = BTreeMap::new();
        for (endpoint, requested_by) in &authored.requests {
            let (value, origin) = if let Some(origin) = &network_block {
                (false, origin.clone())
            } else if let Some(file) = authored.denies.get(endpoint) {
                (false, Origin::File(file.to_owned()))
            } else if let Some(ceiling) = ceilings.iter().find(|ceiling| {
                ceiling.deny_egress.contains(endpoint)
                    || ceiling
                        .egress
                        .as_ref()
                        .is_some_and(|allowed| !allowed.contains(endpoint))
            }) {
                (false, Origin::Authority(ceiling.authority.to_owned()))
            } else if owner.egress.contains(endpoint) {
                (true, Origin::OwnerGrant)
            } else {
                return Err(UngrantedEgress {
                    endpoint: endpoint.clone(),
                    requested_by: requested_by.clone(),
                });
            };
            egress.insert(endpoint.clone(), Selected { value, origin });
        }
        Ok(egress)
    })?;
    let _sizing = tracing::debug_span!("policy.resources").entered();
    Ok(EffectivePolicy {
        egress,
        network_block,
        cpus: size(
            workload.resources.cpus.as_ref(),
            defaults,
            |r| r.cpus,
            ceilings,
            |c| c.max_cpus,
        ),
        memory_mib: size(
            workload.resources.memory_mib.as_ref(),
            defaults,
            |r| r.memory_mib,
            ceilings,
            |c| c.max_memory_mib,
        ),
    })
}

fn size<T: Copy + Ord>(
    authored: Option<&Selected<T>>,
    defaults: &ResourceDefaults<'_>,
    requested: impl Fn(&ResourceRequest) -> Option<T>,
    ceilings: &[Ceiling],
    maximum: impl Fn(&Ceiling) -> Option<T>,
) -> ResourceDecision<T> {
    let requested = authored.cloned().or_else(|| {
        defaults.highest_first().find_map(|layer| {
            requested(&layer.resources).map(|value| selected(value, &layer.authority))
        })
    });
    let ceiling = ceilings
        .iter()
        .filter_map(|layer| maximum(layer).map(|value| (value, &layer.authority)))
        .min_by_key(|&(value, _)| value)
        .map(|(value, authority)| selected(value, authority));
    ResourceDecision { requested, ceiling }
}

fn selected<T>(value: T, authority: &str) -> Selected<T> {
    Selected {
        value,
        origin: Origin::Authority(authority.to_owned()),
    }
}
