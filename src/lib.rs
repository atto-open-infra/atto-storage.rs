//! Trusted host policy for acknowledging a single committed operation.
//! Authenticate receipt sources before calling. The checker cannot make a
//! backend durable or establish trust in a caller-supplied membership list.
use std::collections::{BTreeMap, BTreeSet};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Commit {
    pub tenant: String,
    pub actor: String,
    pub epoch: u64,
    pub position: u64,
    pub digest: [u8; 32],
    pub configuration: u64,
}
#[derive(Debug)]
pub enum Profile {
    Ephemeral,
    Local { node: String },
    Remote { bucket: String },
    Quorum,
    GeoQuorum { minimum_regions: usize },
}
#[derive(Debug)]
pub enum Evidence<'a> {
    Memory,
    Local(&'a str),
    Published(&'a str),
    Replica(&'a str),
}
#[derive(Debug)]
pub struct Receipt<'a> {
    pub commit: &'a Commit,
    pub evidence: Evidence<'a>,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidPolicy,
    WrongCommit,
    UnknownReplica,
    Insufficient,
    Duplicate,
}
/// Fixed voter IDs mapped to trusted region names. No membership changes in flight.
pub struct Policy {
    profile: Profile,
    configuration: u64,
    regions: BTreeMap<String, String>,
}
fn valid(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.contains('\0')
}
impl Policy {
    pub fn new(
        profile: Profile,
        configuration: u64,
        regions: BTreeMap<String, String>,
    ) -> Result<Self, Error> {
        if configuration == 0
            || regions.len() > 255
            || regions
                .iter()
                .any(|(id, region)| !valid(id) || !valid(region))
        {
            return Err(Error::InvalidPolicy);
        }
        match &profile {
            Profile::Local { node } if !valid(node) => return Err(Error::InvalidPolicy),
            Profile::Remote { bucket } if !valid(bucket) => return Err(Error::InvalidPolicy),
            Profile::Quorum | Profile::GeoQuorum { .. } if regions.len() < 3 => {
                return Err(Error::InvalidPolicy)
            }
            Profile::GeoQuorum { minimum_regions }
                if *minimum_regions < 2
                    || *minimum_regions > regions.values().collect::<BTreeSet<_>>().len() =>
            {
                return Err(Error::InvalidPolicy)
            }
            _ => {}
        }
        Ok(Self {
            profile,
            configuration,
            regions,
        })
    }
    pub fn acknowledge(&self, expected: &Commit, receipts: &[Receipt<'_>]) -> Result<(), Error> {
        if expected.configuration != self.configuration
            || expected.epoch == 0
            || !valid(&expected.actor)
            || !valid(&expected.tenant)
        {
            return Err(Error::WrongCommit);
        }
        if receipts.len() > 256 {
            return Err(Error::InvalidPolicy);
        }
        let mut voters = BTreeSet::new();
        let mut zones = BTreeSet::new();
        let mut found = false;
        for r in receipts {
            if r.commit != expected {
                return Err(Error::WrongCommit);
            }
            match (&self.profile, &r.evidence) {
                (Profile::Ephemeral, Evidence::Memory) => found = true,
                (Profile::Local { node }, Evidence::Local(id)) if node == id => found = true,
                (Profile::Remote { bucket }, Evidence::Published(id)) if bucket == id => {
                    found = true
                }
                (Profile::Quorum | Profile::GeoQuorum { .. }, Evidence::Replica(id)) => {
                    let region = self.regions.get(*id).ok_or(Error::UnknownReplica)?;
                    if !voters.insert(*id) {
                        return Err(Error::Duplicate);
                    }
                    zones.insert(region);
                }
                _ => {}
            }
        }
        let majority = voters.len() > self.regions.len() / 2;
        let ok = match self.profile {
            Profile::Quorum => majority,
            Profile::GeoQuorum { minimum_regions } => majority && zones.len() >= minimum_regions,
            _ => found,
        };
        if ok {
            Ok(())
        } else {
            Err(Error::Insufficient)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_downgrade_or_cross_operation_replay() {
        let op = Commit {
            tenant: "shop".into(),
            actor: "cart".into(),
            epoch: 4,
            position: 3,
            digest: [1; 32],
            configuration: 2,
        };
        let local = Receipt {
            commit: &op,
            evidence: Evidence::Local("a"),
        };
        let remote = Policy::new(
            Profile::Remote {
                bucket: "archive".into(),
            },
            2,
            BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(remote.acknowledge(&op, &[local]), Err(Error::Insufficient));
        let regions = BTreeMap::from([
            ("a".into(), "east".into()),
            ("b".into(), "east".into()),
            ("c".into(), "west".into()),
        ]);
        let geo = Policy::new(Profile::GeoQuorum { minimum_regions: 2 }, 2, regions).unwrap();
        let ack = |id| Receipt {
            commit: &op,
            evidence: Evidence::Replica(id),
        };
        assert_eq!(
            geo.acknowledge(&op, &[ack("a"), ack("a")]),
            Err(Error::Duplicate)
        );
        assert_eq!(
            geo.acknowledge(&op, &[ack("a"), ack("b")]),
            Err(Error::Insufficient)
        );
        assert_eq!(
            geo.acknowledge(&op, &[ack("a"), ack("d")]),
            Err(Error::UnknownReplica)
        );
        assert_eq!(geo.acknowledge(&op, &[ack("a"), ack("c")]), Ok(()));
        let mut other = op.clone();
        other.digest = [2; 32];
        assert_eq!(
            geo.acknowledge(&other, &[ack("a"), ack("c")]),
            Err(Error::WrongCommit)
        );
    }
}

pub mod recovery;
