//! Security score (0-100) built on the local Security Audit (PRD §9.2).
//!
//! Each problem has a maximum penalty. A problem affecting `n` of `total` passwords costs
//! `cap * sqrt(n / total)`, so the first cases weigh the most. Old passwords are informative and
//! cost nothing. While a password is known to be breached the whole score is scaled down, so it
//! never reads [`ScoreLevel::Solid`]. A fix's points are a difference of rounded scores, so in a
//! large vault they can be 0; hosts hide the number then.
//! Everything here works on item ids; no password material.

use std::collections::HashSet;

use crate::session::AuditReport;

const BREACHED_CAP: f64 = 40.0;
const WEAK_CAP: f64 = 30.0;
const REUSED_CAP: f64 = 20.0;
const MISSING_2FA_CAP: f64 = 10.0;
/// Scale applied while a password is known to be breached; keeps the maximum at 79.
const BREACHED_SCALE: f64 = 0.79;
const SOLID_FROM: u32 = 80;
const CAN_IMPROVE_FROM: u32 = 50;

/// Qualitative bucket of a score.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScoreLevel {
    /// 0-49.
    AtRisk,
    /// 50-79.
    CanImprove,
    /// 80-100.
    Solid,
}

/// What one suggested fix is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FixKind {
    /// Passwords found in known breaches.
    Breached,
    /// The largest group of items sharing one password.
    ReusedGroup,
    /// Passwords that are easy to guess.
    Weak,
    /// Logins with no saved one-time code.
    Missing2fa,
}

/// One suggested fix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScoreFix {
    /// Kind of problem.
    pub kind: FixKind,
    /// Items to fix.
    pub item_ids: Vec<String>,
    /// Points the score gains when all of them are fixed.
    pub points: u32,
}

/// Result of [`crate::session::Session::security_score`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityScore {
    /// 0-100.
    pub score: u32,
    /// Bucket of `score`.
    pub level: ScoreLevel,
    /// Items with a password; the sum of the four lists below.
    pub total: u32,
    /// Breached or weak.
    pub at_risk: Vec<String>,
    /// Reused and not `at_risk`.
    pub reused: Vec<String>,
    /// Old and in neither list above.
    pub old: Vec<String>,
    /// Everything else.
    pub good: Vec<String>,
    /// Suggested fixes, most urgent first.
    pub fixes: Vec<ScoreFix>,
    /// Whether breach results were part of the score.
    pub breach_checked: bool,
}

/// Problem sets the penalties are computed from.
#[derive(Clone, Default)]
struct Problems<'a> {
    breached: HashSet<&'a str>,
    weak: HashSet<&'a str>,
    reused: Vec<HashSet<&'a str>>,
    missing_2fa: HashSet<&'a str>,
}

impl Problems<'_> {
    fn score(&self, total: usize) -> u32 {
        if total == 0 {
            return 100;
        }
        let penalty = |cap: f64, n: usize| cap * (n as f64 / total as f64).sqrt();
        let reused: usize = self.reused.iter().map(HashSet::len).sum();
        let lost = penalty(BREACHED_CAP, self.breached.len())
            + penalty(WEAK_CAP, self.weak.len())
            + penalty(REUSED_CAP, reused)
            + penalty(MISSING_2FA_CAP, self.missing_2fa.len());
        let scale = if self.breached.is_empty() {
            1.0
        } else {
            BREACHED_SCALE
        };
        ((100.0 - lost) * scale).round().clamp(0.0, 100.0) as u32
    }

    /// The problems left after fixing `ids`: a new password clears every password problem, a
    /// saved one-time code only clears the missing-2FA one.
    fn without(&self, kind: FixKind, ids: &[String]) -> Self {
        let mut left = self.clone();
        for id in ids {
            let id = id.as_str();
            if kind == FixKind::Missing2fa {
                left.missing_2fa.remove(id);
            } else {
                left.breached.remove(id);
                left.weak.remove(id);
                for group in &mut left.reused {
                    group.remove(id);
                }
            }
        }
        // A password left on a single item is not reused anymore.
        left.reused.retain(|g| g.len() > 1);
        left
    }
}

/// Score an audit. `passwords` are the ids of every item with a password; `breached` is `None`
/// when no breach check was run. Unknown breached ids are ignored.
pub(crate) fn compute(
    report: &AuditReport,
    passwords: &[String],
    breached: Option<&[String]>,
) -> SecurityScore {
    let known: HashSet<&str> = passwords.iter().map(String::as_str).collect();
    let problems = Problems {
        breached: breached
            .unwrap_or_default()
            .iter()
            .map(String::as_str)
            .filter(|id| known.contains(id))
            .collect(),
        weak: report.weak.iter().map(String::as_str).collect(),
        reused: report
            .reused
            .iter()
            .map(|g| g.iter().map(String::as_str).collect())
            .collect(),
        missing_2fa: report.missing_2fa.iter().map(String::as_str).collect(),
    };
    let total = passwords.len();
    let score = problems.score(total);

    let in_reuse: HashSet<&str> = problems.reused.iter().flatten().copied().collect();
    let old_ids: HashSet<&str> = report.old.iter().map(String::as_str).collect();
    let (mut at_risk, mut reused, mut old, mut good) = (vec![], vec![], vec![], vec![]);
    for id in passwords {
        let key = id.as_str();
        let list = if problems.breached.contains(key) || problems.weak.contains(key) {
            &mut at_risk
        } else if in_reuse.contains(key) {
            &mut reused
        } else if old_ids.contains(key) {
            &mut old
        } else {
            &mut good
        };
        list.push(id.clone());
    }

    let breached_ids: Vec<String> = passwords
        .iter()
        .filter(|id| problems.breached.contains(id.as_str()))
        .cloned()
        .collect();
    let mut largest: Vec<String> = Vec::new();
    for group in &report.reused {
        if group.len() > largest.len() {
            largest.clone_from(group);
        }
    }
    let fixes = [
        (FixKind::Breached, breached_ids),
        (FixKind::ReusedGroup, largest),
        (FixKind::Weak, report.weak.clone()),
        (FixKind::Missing2fa, report.missing_2fa.clone()),
    ]
    .into_iter()
    .filter(|(_, ids)| !ids.is_empty())
    .map(|(kind, item_ids)| {
        let after = problems.without(kind, &item_ids).score(total);
        ScoreFix {
            kind,
            points: after.saturating_sub(score),
            item_ids,
        }
    })
    .collect();

    SecurityScore {
        score,
        level: match score {
            s if s >= SOLID_FROM => ScoreLevel::Solid,
            s if s >= CAN_IMPROVE_FROM => ScoreLevel::CanImprove,
            _ => ScoreLevel::AtRisk,
        },
        total: u32::try_from(total).unwrap_or(u32::MAX),
        at_risk,
        reused,
        old,
        good,
        fixes,
        breach_checked: breached.is_some(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("i{i:03}")).collect()
    }

    #[test]
    fn clean_and_empty_vaults_score_100() {
        for passwords in [ids(0), ids(10)] {
            let s = compute(&AuditReport::default(), &passwords, None);
            assert_eq!((s.score, s.level), (100, ScoreLevel::Solid));
            assert_eq!(s.good, passwords);
            assert!(s.fixes.is_empty() && !s.breach_checked);
        }
    }

    #[test]
    fn known_vector_splits_each_password_once_and_orders_fixes() {
        let p = ids(100);
        let report = AuditReport {
            weak: p[0..9].to_vec(),
            reused: vec![p[5..11].to_vec(), p[20..22].to_vec()],
            old: p[8..30].to_vec(),
            missing_2fa: p[40..44].to_vec(),
        };
        let breached = vec![p[0].clone(), "gone".to_string()];
        let s = compute(&report, &p, Some(&breached));
        // (100 - 40*0.1 - 30*0.3 - 20*sqrt(0.08) - 10*0.2) * 0.79 = 62.68
        assert_eq!((s.score, s.level), (63, ScoreLevel::CanImprove));
        assert_eq!(
            (s.at_risk.len(), s.reused.len(), s.old.len(), s.good.len()),
            (9, 4, 17, 70)
        );
        assert_eq!(s.total, 100);
        assert!(s.breach_checked);
        let kinds: Vec<FixKind> = s.fixes.iter().map(|f| f.kind).collect();
        assert_eq!(
            kinds,
            [
                FixKind::Breached,
                FixKind::ReusedGroup,
                FixKind::Weak,
                FixKind::Missing2fa
            ]
        );
        assert_eq!(s.fixes[0].item_ids, vec![p[0].clone()]);
        assert_eq!(s.fixes[1].item_ids, p[5..11].to_vec());
        let points: Vec<u32> = s.fixes.iter().map(|f| f.points).collect();
        assert_eq!(points, [21, 4, 31, 1]);
    }

    #[test]
    fn a_password_left_on_one_item_is_not_reused_anymore() {
        let p = ids(100);
        let report = AuditReport {
            weak: p[0..1].to_vec(),
            reused: vec![p[0..2].to_vec()],
            ..AuditReport::default()
        };
        let s = compute(&report, &p, None);
        assert_eq!(s.score, 94);
        // Fixing only the weak one leaves its twin unique, so the whole 6 points come back.
        assert_eq!(s.fixes[1].kind, FixKind::Weak);
        assert_eq!(s.fixes[1].points, 6);
    }

    #[test]
    fn a_breached_password_is_never_solid() {
        let p = ids(1000);
        let s = compute(&AuditReport::default(), &p, Some(&p[0..1]));
        assert_eq!((s.score, s.level), (78, ScoreLevel::CanImprove));
        assert_eq!(s.fixes[0].points, 22);
    }

    #[test]
    fn everything_wrong_stays_in_range() {
        let p = ids(3);
        let report = AuditReport {
            weak: p.clone(),
            reused: vec![p.clone()],
            old: p.clone(),
            missing_2fa: p.clone(),
        };
        let s = compute(&report, &p, Some(&p));
        assert_eq!((s.score, s.level), (0, ScoreLevel::AtRisk));
        assert_eq!(s.fixes[0].points, 90);
    }
}
