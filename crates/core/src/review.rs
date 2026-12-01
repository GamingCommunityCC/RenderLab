use crate::analysis::{Frame, Report};
use crate::capture::{CommandKind, QueueKind, Timestamps};
use std::collections::{HashMap, HashSet};
use std::hash::Hash;

/// Time between adjacent captured commands on the same queue and clock.
/// Missing timestamps and overlapping intervals have no known gap.
pub fn queue_gaps(frame: &Frame) -> HashMap<u64, u64> {
    let mut previous = HashMap::new();
    let mut gaps = HashMap::new();
    for command in &frame.commands {
        let clock = command.gpu_frequency_hz;
        if let Some((Some(end), Some(frequency))) =
            previous.insert(command.queue, (command.gpu_end, clock))
            && Some(frequency) == clock
            && let Some(begin) = command.gpu_begin.filter(|&begin| begin >= end)
            && let Ok(gap) = (Timestamps {
                begin: end,
                end: begin,
                frequency_hz: frequency,
            })
            .duration_ns()
        {
            gaps.insert(command.id, gap);
        }
    }
    gaps
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchBasis {
    GuestOperation,
    UniqueLabel,
    QueueSequence,
}

#[derive(Debug, Clone, Copy)]
pub struct CommandPair {
    pub baseline: usize,
    pub candidate: usize,
    pub basis: MatchBasis,
}

/// Keep only keys that identify one command; repeated links on the same command
/// are harmless, but a key shared by different commands is ambiguous.
fn unique<K: Eq + Hash>(pairs: impl IntoIterator<Item = (K, usize)>) -> HashMap<K, Option<usize>> {
    let mut keys = HashMap::new();
    for (key, index) in pairs {
        keys.entry(key)
            .and_modify(|previous| {
                if *previous != Some(index) {
                    *previous = None;
                }
            })
            .or_insert(Some(index));
    }
    keys
}

fn guest_index(frame: &Frame) -> HashMap<(&str, CommandKind), Option<usize>> {
    unique(frame.commands.iter().enumerate().flat_map(|(i, command)| {
        frame
            .guest_links
            .get(&command.id)
            .into_iter()
            .flatten()
            .filter(|link| !link.is_empty())
            .map(move |link| ((link.as_str(), command.kind), i))
    }))
}

fn label_index(frame: &Frame) -> HashMap<(&str, CommandKind), Option<usize>> {
    unique(
        frame
            .commands
            .iter()
            .enumerate()
            .filter(|(_, c)| !c.label.is_empty())
            .map(|(i, c)| ((c.label.as_str(), c.kind), i)),
    )
}

type QueueSequence<'a> = HashMap<(&'a str, QueueKind), Vec<usize>>;

fn queue_sequences<'a>(report: &'a Report, frame: &Frame) -> QueueSequence<'a> {
    let labels = unique(
        report
            .queues
            .iter()
            .enumerate()
            .filter(|(_, queue)| !queue.label.is_empty())
            .map(|(i, queue)| ((queue.label.as_str(), queue.kind), i)),
    );
    let keys: HashMap<_, _> = labels
        .into_iter()
        .filter_map(|(key, i)| Some((report.queues[i?].id, key)))
        .collect();
    let mut sequences = QueueSequence::new();
    for (i, command) in frame.commands.iter().enumerate() {
        if let Some(&key) = keys.get(&command.queue) {
            sequences.entry(key).or_default().push(i);
        }
    }
    sequences
}

/// Pair commands by independent guest or label evidence, then by identical
/// recorded command sequences on uniquely identified queues.
pub fn command_pairs(baseline: &Report, candidate: &Report) -> Vec<CommandPair> {
    let (Some(a), Some(b)) = (&baseline.frame, &candidate.frame) else {
        return Vec::new();
    };
    let mut pairs = Vec::new();
    let mut left_used = HashSet::new();
    let mut right_used = HashSet::new();
    let mut left_conflicts = HashSet::new();
    let mut right_conflicts = HashSet::new();
    if baseline
        .metadata
        .guest_sha256
        .as_ref()
        .zip(candidate.metadata.guest_sha256.as_ref())
        .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
    {
        let left = guest_index(a);
        let right = guest_index(b);
        let candidates: HashSet<_> = left
            .into_iter()
            .filter_map(|(key, i)| Some((i?, (*right.get(&key)?)?)))
            .collect();
        let unique_left = unique(candidates.iter().copied());
        let unique_right = unique(candidates.iter().map(|&(i, j)| (j, i)));
        for (i, j) in candidates {
            if unique_left[&i] == Some(j) && unique_right[&j] == Some(i) {
                pairs.push(CommandPair {
                    baseline: i,
                    candidate: j,
                    basis: MatchBasis::GuestOperation,
                });
                left_used.insert(i);
                right_used.insert(j);
            } else {
                left_conflicts.insert(i);
                right_conflicts.insert(j);
            }
        }
    }
    let right_labels = label_index(b);
    for (key, left) in label_index(a) {
        if let (Some(i), Some(&Some(j))) = (left, right_labels.get(&key))
            && !left_used.contains(&i)
            && !right_used.contains(&j)
            && !left_conflicts.contains(&i)
            && !right_conflicts.contains(&j)
        {
            pairs.push(CommandPair {
                baseline: i,
                candidate: j,
                basis: MatchBasis::UniqueLabel,
            });
        }
    }
    let by_left: HashMap<_, _> = pairs.iter().map(|p| (p.baseline, p.candidate)).collect();
    let by_right: HashMap<_, _> = pairs.iter().map(|p| (p.candidate, p.baseline)).collect();
    let candidate_queues = queue_sequences(candidate, b);
    for (key, left) in queue_sequences(baseline, a) {
        let Some(right) = candidate_queues.get(&key) else {
            continue;
        };
        if left.len() != right.len()
            || !left.iter().zip(right).all(|(&i, &j)| {
                let (x, y) = (&a.commands[i], &b.commands[j]);
                !x.label.is_empty()
                    && x.label == y.label
                    && x.kind == y.kind
                    && !left_conflicts.contains(&i)
                    && !right_conflicts.contains(&j)
                    && by_left.get(&i).is_none_or(|&known| known == j)
                    && by_right.get(&j).is_none_or(|&known| known == i)
            })
        {
            continue;
        }
        pairs.extend(
            left.into_iter()
                .zip(right.iter().copied())
                .filter(|(i, _)| !by_left.contains_key(i))
                .map(|(baseline, candidate)| CommandPair {
                    baseline,
                    candidate,
                    basis: MatchBasis::QueueSequence,
                }),
        );
    }
    pairs.sort_unstable_by_key(|pair| pair.baseline);
    pairs
}
