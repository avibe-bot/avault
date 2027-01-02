//! Preparation order for resident delivery: source I/O, then local key
//! snapshot, then keyless materialization and the final freshness check.
use super::*;

pub(super) struct Delivery {
    grant: Option<GrantKey>,
    standard: bool,
    batches: BTreeMap<String, source::Batch>,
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
        // Validate the entire plan before any account is contacted. One
        // source id must identify exactly one authenticated envelope.
        let mut groups = BTreeMap::new();
        for material in inputs {
            match material {
                Material::Local { tier, .. } => match tier {
                    SecretTier::Standard => standard = true,
                    SecretTier::Protected => protected = true,
                },
                Material::Source {
                    source_envelope,
                    vault_id,
                    item_id,
                    field_id,
                    ..
                } => {
                    let id = source_envelope.source();
                    usage.include(id);
                    source::require_bound(source_envelope, vault_id)?;
                    let (env, refs) = groups
                        .entry(id)
                        .or_insert_with(|| (source_envelope.as_ref(), BTreeSet::new()));
                    if *env != source_envelope.as_ref() {
                        return Err(source::Code::Failed.into());
                    }
                    if !avault_core::external_source::valid_provider_id(item_id)
                        || !source::valid_field(field_id)
                    {
                        return Err(source::Code::Failed.into());
                    }
                    refs.insert((vault_id.clone(), item_id.clone(), field_id.clone()));
                }
            }
        }
        // Omission is now valid without Protected material. An explicit
        // binding still fails closed, including on a Standard-only request.
        let grant = grant_id.map(grant_key_from_id).transpose()?;
        if protected && grant.is_none() {
            bail!("grant_id is required");
        }
        let mut batches = BTreeMap::new();
        for (id, (env, refs)) in groups {
            let keys = refs.into_iter().collect::<Vec<_>>();
            let batch = agent.sources.batch(&agent.master, usage, env, &keys)?;
            batches.insert(id.to_owned(), batch);
        }
        source::Batch::prepare_all(&agent.sources, &agent.master, usage, &mut batches)?;
        Ok(Self {
            grant,
            standard,
            batches,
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
                    batches: &self.batches,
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
                batches: &self.batches,
            })
        }
    }

    pub(super) fn hand_over(
        self,
        agent: &AgentShared,
        peer: Option<&UnixStream>,
    ) -> anyhow::Result<()> {
        source::Batch::check_all(&agent.sources, &self.batches)?;
        if peer.is_some_and(avault_store::unix_stream_peer_disconnected) {
            bail!("agent client disconnected before delivery");
        }
        Ok(())
    }
}

pub(super) struct Keys<'a> {
    master: Option<&'a MasterKey>,
    grant: Option<&'a GrantEntry>,
    batches: &'a BTreeMap<String, source::Batch>,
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
                source_envelope,
                vault_id,
                item_id,
                field_id,
                ..
            } => Ok(self
                .batches
                .get(source_envelope.source())
                .ok_or(source::Code::Failed)?
                .get(vault_id, item_id, field_id)?),
        }
    }
}
