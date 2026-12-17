//! Reachability: spread "how automatically does this run" from entry files along import edges.
//!
//! Ecosystem-agnostic: callers supply the entry files and a function giving each file's
//! resolved in-package imports.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::model::Tier;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reach {
    /// Most automatic tier at which this file runs.
    pub tier: Tier,
    /// Entry points (hook names, `main`, `exports`, `bin`) that lead here at any tier.
    pub reached_from: BTreeSet<String>,
    /// One shortest import chain from an entry file at `tier` to this file (inclusive).
    pub chain: Vec<String>,
}

/// Breadth-first from every entry. A file is revisited only when it gains a more automatic
/// tier or a new entry point, so this terminates on cyclic imports.
///
/// `edges` gives each file's imports, each flagged when it is deferred (made inside a function
/// that doesn't run at load time): a deferred import from import-time code runs only on call.
pub fn propagate<F>(
    entries: BTreeMap<String, (Tier, BTreeSet<String>)>,
    edges: F,
) -> BTreeMap<String, Reach>
where
    F: Fn(&str) -> Vec<(String, bool)>,
{
    let mut reach: BTreeMap<String, Reach> = BTreeMap::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    for (path, (tier, from)) in entries {
        reach.insert(
            path.clone(),
            Reach {
                tier,
                reached_from: from,
                chain: vec![path.clone()],
            },
        );
        queue.push_back(path);
    }
    // Process the most automatic entries first so chains are shortest for the best tier.
    let mut ordered: Vec<String> = queue.drain(..).collect();
    ordered.sort_by_key(|p| reach[p].tier);
    queue.extend(ordered);

    while let Some(path) = queue.pop_front() {
        let base = reach[&path].clone();
        for (target, deferred) in edges(&path) {
            let mut current = base.clone();
            if deferred && current.tier == Tier::Import {
                current.tier = Tier::Call;
            }
            let mut chain = current.chain.clone();
            chain.push(target.clone());
            match reach.get_mut(&target) {
                None => {
                    reach.insert(
                        target.clone(),
                        Reach {
                            tier: current.tier,
                            reached_from: current.reached_from.clone(),
                            chain,
                        },
                    );
                    queue.push_back(target);
                }
                Some(existing) => {
                    let better_tier = current.tier < existing.tier;
                    let new_entries = !existing.reached_from.is_superset(&current.reached_from);
                    if better_tier {
                        existing.tier = current.tier;
                        existing.chain = chain;
                    }
                    if new_entries {
                        existing
                            .reached_from
                            .extend(current.reached_from.iter().cloned());
                    }
                    if better_tier || new_entries {
                        queue.push_back(target);
                    }
                }
            }
        }
    }
    reach
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(list: &[(&str, Tier, &str)]) -> BTreeMap<String, (Tier, BTreeSet<String>)> {
        list.iter()
            .map(|(p, t, via)| (p.to_string(), (*t, BTreeSet::from([via.to_string()]))))
            .collect()
    }

    fn graph<'a>(edges: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Vec<(String, bool)> + 'a {
        move |from| {
            edges
                .iter()
                .filter(|(a, _)| *a == from)
                .map(|(_, b)| (b.to_string(), false))
                .collect()
        }
    }

    #[test]
    fn install_tier_flows_down_the_chain() {
        let r = propagate(
            entries(&[("setup.js", Tier::Install, "preinstall")]),
            graph(&[("setup.js", "lib/a.js"), ("lib/a.js", "lib/b.js")]),
        );
        assert_eq!(r["lib/b.js"].tier, Tier::Install);
        assert_eq!(
            r["lib/b.js"].chain,
            vec!["setup.js", "lib/a.js", "lib/b.js"]
        );
    }

    #[test]
    fn most_automatic_tier_wins_and_entries_merge() {
        let r = propagate(
            entries(&[
                ("index.js", Tier::Import, "main"),
                ("setup.js", Tier::Install, "postinstall"),
            ]),
            graph(&[("index.js", "lib/x.js"), ("setup.js", "lib/x.js")]),
        );
        let x = &r["lib/x.js"];
        assert_eq!(x.tier, Tier::Install);
        assert_eq!(x.chain, vec!["setup.js", "lib/x.js"]);
        assert_eq!(
            x.reached_from.iter().cloned().collect::<Vec<_>>(),
            vec!["main", "postinstall"]
        );
    }

    #[test]
    fn cycles_terminate() {
        let r = propagate(
            entries(&[("a.js", Tier::Import, "main")]),
            graph(&[("a.js", "b.js"), ("b.js", "a.js")]),
        );
        assert_eq!(r.len(), 2);
        assert_eq!(r["a.js"].chain, vec!["a.js"]);
    }
}
