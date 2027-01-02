//! Preparation order for resident delivery: source I/O, then local key
//! snapshot, then keyless materialization and the final freshness check.
use super::*;

pub(super) struct Delivery {
    grant: Option<GrantKey>,
    standard: bool,
    batch: Option<source::Batch>,
}

impl Delivery {
    pub(super) fn prepare<'a>(
        agent: &AgentShared,
        usage: &mut source::Usage,
        grant_id: Option<String>,
        inputs: impl IntoIterator<Item = &'a Material>,
    ) -> anyhow::Result<Self> {
        let mut standard = false;
        let mut protected = false;
        let mut refs = BTreeSet::new();
        let mut envelope = None;
        for material in inputs {
            match material {
                Material::Local { tier, .. } => match tier {
                    SecretTier::Standard => standard = true,
                    SecretTier::Protected => protected = true,
                },
                Material::Source {
                    source_envelope,
                    item_id,
                    field_id,
                    ..
                } => {
                    usage.active = true;
                    if envelope
                        .replace(source_envelope.as_ref())
                        .is_some_and(|prev| prev != source_envelope.as_ref())
                    {
                        bail!("conflicting source inputs");
                    }
                    if !avault_core::external_source::valid_provider_id(item_id)
                        || !source::valid_field(field_id)
                    {
                        bail!("invalid source reference");
                    }
                    refs.insert((item_id.clone(), field_id.clone()));
                }
            }
        }
        let grant = if protected {
            Some(grant_key_from_id(
                grant_id.context("grant_id is required")?,
            )?)
        } else {
            None
        };
        let batch = if let Some(env) = envelope {
            Some(agent.sources.batch(
                &agent.master,
                usage,
                env,
                &refs.into_iter().collect::<Vec<_>>(),
            )?)
        } else {
            None
        };
        Ok(Self {
            grant,
            standard,
            batch,
        })
    }

    pub(super) fn open<T>(
        &self,
        agent: &AgentShared,
        f: impl FnOnce(&Keys<'_>) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        if let Some(scope) = &self.grant {
            open_with_grant(agent, scope, self.standard, |grant, master| {
                f(&Keys {
                    grant: Some(grant),
                    master,
                    batch: self.batch.as_ref(),
                })
            })
        } else {
            let master = if self.standard {
                Some(agent.master.get()?)
            } else {
                None
            };
            f(&Keys {
                grant: None,
                master: master.as_deref(),
                batch: self.batch.as_ref(),
            })
        }
    }

    pub(super) fn hand_over(self, agent: &AgentShared) -> anyhow::Result<()> {
        if let Some(batch) = self.batch {
            batch.check(&agent.sources)?;
        }
        Ok(())
    }
}

pub(super) struct Keys<'a> {
    master: Option<&'a MasterKey>,
    grant: Option<&'a GrantEntry>,
    batch: Option<&'a source::Batch>,
}
impl Keys<'_> {
    pub(super) fn value(
        &self,
        name: &str,
        material: &Material,
    ) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        match material {
            Material::Local {
                tier: SecretTier::Standard,
                envelope,
            } => {
                let master = self
                    .master
                    .context("standard-tier secret requires a master key")?;
                avault_core::open(master.as_bytes(), name, envelope).context("envelope open failed")
            }
            Material::Local {
                tier: SecretTier::Protected,
                envelope,
            } => open_secret_with_grant(
                name,
                envelope,
                self.grant.context("grant is missing or expired")?,
            ),
            Material::Source {
                item_id, field_id, ..
            } => Ok(self
                .batch
                .context("missing source")?
                .get(item_id, field_id)?),
        }
    }
}
