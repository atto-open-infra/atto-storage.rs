//! Post-recovery audit. Times are elapsed durations from a trusted host.
//! A passing observation is not a forecast or permission to serve stale data.
use super::*;
use std::time::Duration;
#[derive(Debug, PartialEq, Eq)]
pub struct Measurement {
    pub downtime: Duration,
    pub lost_positions: u64,
}
pub struct Objective {
    pub max_downtime: Duration,
    pub max_lost_positions: u64,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    Evidence(Error),
    Lineage,
    Exceeded(Measurement),
}
impl Policy {
    /// Compare the acknowledged high-water mark with the recovered prefix
    /// before replay or new writes. Both must have authenticated receipts.
    /// Positions count ledger entries, not bytes or wall-clock seconds.
    pub fn assess(
        &self,
        goal: &Objective,
        high: &Commit,
        high_evidence: &[Receipt<'_>],
        restored: &Commit,
        restored_evidence: &[Receipt<'_>],
        downtime: Duration,
    ) -> Result<Measurement, Failure> {
        self.acknowledge(high, high_evidence)
            .map_err(Failure::Evidence)?;
        self.acknowledge(restored, restored_evidence)
            .map_err(Failure::Evidence)?;
        if high.tenant != restored.tenant
            || high.actor != restored.actor
            || high.epoch != restored.epoch
            || high.position == restored.position && high.digest != restored.digest
        {
            return Err(Failure::Lineage);
        }
        let lost_positions = high
            .position
            .checked_sub(restored.position)
            .ok_or(Failure::Lineage)?;
        let m = Measurement {
            downtime,
            lost_positions,
        };
        if downtime > goal.max_downtime || lost_positions > goal.max_lost_positions {
            Err(Failure::Exceeded(m))
        } else {
            Ok(m)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn budgets_and_identity() {
        let policy = Policy::new(Profile::Local { node: "a".into() }, 1, BTreeMap::new()).unwrap();
        let high = Commit {
            tenant: "shop".into(),
            actor: "order".into(),
            epoch: 1,
            position: 7,
            configuration: 1,
            digest: [1; 32],
        };
        let goal = Objective {
            max_downtime: Duration::from_secs(1),
            max_lost_positions: 1,
        };
        let check = |c: &Commit, t| {
            policy.assess(
                &goal,
                &high,
                &[Receipt {
                    commit: &high,
                    evidence: Evidence::Local("a"),
                }],
                c,
                &[Receipt {
                    commit: c,
                    evidence: Evidence::Local("a"),
                }],
                Duration::from_secs(t),
            )
        };
        let mut c = high.clone();
        c.position = 6;
        assert_eq!(check(&c, 1).unwrap().lost_positions, 1);
        assert!(matches!(check(&c, 2), Err(Failure::Exceeded(_))));
        c.position = 5;
        assert!(matches!(check(&c, 1), Err(Failure::Exceeded(_))));
        c.position = 8;
        assert_eq!(check(&c, 1), Err(Failure::Lineage));
        c.position = 7;
        c.digest = [2; 32];
        assert_eq!(check(&c, 1), Err(Failure::Lineage));
        c.position = 6;
        c.actor = "alien".into();
        assert_eq!(check(&c, 0), Err(Failure::Lineage));
    }
}
