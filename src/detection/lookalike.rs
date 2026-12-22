//! Look-alike detection between a link's host and a known-bad (IOC) domain.
//!
//! Exact IOC matching is easy to dodge by registering a near copy of the domain. This module
//! decides whether a host *imitates* an IOC domain. It is a heuristic, so the rule built on it
//! reports a moderate, non-critical signal and records which kind of resemblance it found.
//!
//! Registrable-domain splitting uses a tiny built-in list of second-level suffixes (`co.kr`,
//! `com.au`, ...) instead of the full Public Suffix List. That is wrong for rare suffixes; the
//! worst outcome is comparing the wrong label, i.e. a missed or an extra look-alike hit.

use std::collections::HashMap;

use super::{context::domain_suffixes, normalize::latin_lookalike};

/// Second-level labels that, under a two-letter country code, form a public suffix (`co.kr`).
const SECOND_LEVEL: &[&str] = &[
    "co", "com", "net", "org", "ac", "go", "or", "ne", "gov", "edu", "gob", "ltd",
];

/// Names this short or shorter are never matched by "identical name, other suffix"/"embedded".
const MIN_EXACT_NAME_LEN: usize = 5;
/// Upper bound on label characters passed into dynamic-programming edit distance (DNS labels are
/// <= 63 bytes; capping prevents O(N^2) heap allocations on crafted giant URLs).
const MAX_EDIT_DISTANCE_LABEL_CHARS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Same name once look-alike characters are folded: `micros0ft`, `rnicrosoft`, Cyrillic `е`.
    Confusable,
    /// Same name under a different suffix: `secure-login.net` vs `secure-login.com`.
    TldSwap,
    /// One or two characters added, removed, changed or swapped: `mircosoft`.
    EditDistance,
    /// The IOC name plus extra words: `verifyid-login` for `verifyid`.
    EmbeddedLabel,
    /// The whole IOC domain placed in front of an unrelated one: `verifyid.example.attacker.net`.
    EmbeddedSubdomain,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Confusable => "CONFUSABLE",
            Self::TldSwap => "TLD_SWAP",
            Self::EditDistance => "EDIT_DISTANCE",
            Self::EmbeddedLabel => "EMBEDDED_LABEL",
            Self::EmbeddedSubdomain => "EMBEDDED_SUBDOMAIN",
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Self::Confusable => crate::tr!(
                "비슷한 문자로 바꾼 철자",
                "look-alike characters swapped in"
            ),
            Self::TldSwap => crate::tr!(
                "최상위 도메인만 바꾼 이름",
                "same name under a different top-level domain"
            ),
            Self::EditDistance => crate::tr!(
                "한두 글자만 다른 철자",
                "spelling that differs by a letter or two"
            ),
            Self::EmbeddedLabel => crate::tr!(
                "지표 이름에 단어를 덧붙인 형태",
                "indicator name with a word added"
            ),
            Self::EmbeddedSubdomain => crate::tr!(
                "지표 도메인을 하위 도메인처럼 앞에 붙인 형태",
                "indicator domain placed in front like a subdomain"
            ),
        }
    }
}

pub struct Params {
    /// Largest edit distance (0..=2) still treated as a look-alike.
    pub max_distance: usize,
    /// Both names must have at least this many characters for the edit-distance check; short
    /// names have too many innocent neighbours.
    pub min_len: usize,
}

/// A host as a person would read it: punycode decoded, lower-cased, no root dot.
/// `xn--vil-qdd.example` becomes `еvil.example` (Cyrillic е).
pub fn display_host(host: &str) -> String {
    let (decoded, result) = idna::domain_to_unicode(host);
    let s = if result.is_ok() {
        decoded
    } else {
        host.to_string()
    };
    s.trim_end_matches('.').to_lowercase()
}

#[derive(Debug, PartialEq, Eq)]
pub struct Registrable {
    /// Subdomain labels in front of the registrable name (`files` in `files.evil.co.kr`).
    pub prefix: String,
    /// The registrable name (`evil`).
    pub name: String,
    /// Public suffix (`co.kr`).
    pub suffix: String,
}

pub fn split_registrable(host: &str) -> Option<Registrable> {
    let labels: Vec<&str> = host.split('.').filter(|l| !l.is_empty()).collect();
    let n = labels.len();
    if n < 2 {
        return None;
    }
    let two_part =
        n >= 3 && labels[n - 1].chars().count() == 2 && SECOND_LEVEL.contains(&labels[n - 2]);
    let suffix_len = if two_part { 2 } else { 1 };
    let name_idx = n - suffix_len - 1;
    Some(Registrable {
        prefix: labels[..name_idx].join("."),
        name: labels[name_idx].to_string(),
        suffix: labels[name_idx + 1..].join("."),
    })
}

/// Folds characters people confuse so that `micros0ft`, `rnicrosoft`, `micro-soft` and Cyrillic
/// look-alikes all reduce to the same string as `microsoft`. Applied to both sides, so the
/// mapping only has to be consistent, not linguistically correct.
pub(super) fn skeleton(name: &str) -> String {
    let single: String = name
        .chars()
        .filter(|c| *c != '-')
        .map(latin_lookalike)
        .map(|c| match c {
            '0' => 'o',
            '1' | 'i' => 'l',
            '3' => 'e',
            '5' => 's',
            other => other,
        })
        .collect();
    single
        .replace("rn", "m")
        .replace("vv", "w")
        .replace("cl", "d")
}

/// Optimal-string-alignment distance: insert, delete, substitute, or swap two neighbours.
fn edit_distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut d = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=a.len() {
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            d[i][j] = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                d[i][j] = d[i][j].min(d[i - 2][j - 2] + 1);
            }
        }
    }
    d[a.len()][b.len()]
}

/// Does `host` imitate `ioc`? Both are display hosts (see [`display_host`]).
/// Returns `None` for the same registered domain: that is the exact-match rule's job.
pub fn classify(host: &str, ioc: &str, p: &Params) -> Option<Kind> {
    let h = split_registrable(host)?;
    let d = split_registrable(ioc)?;
    if h.name == d.name && h.suffix == d.suffix {
        return None;
    }
    if !h.prefix.is_empty() && (h.prefix == ioc || h.prefix.ends_with(&format!(".{ioc}"))) {
        return Some(Kind::EmbeddedSubdomain);
    }
    let (a, b) = (h.name.as_str(), d.name.as_str());
    let (alen, blen) = (a.chars().count(), b.chars().count());
    if a == b {
        return (alen >= MIN_EXACT_NAME_LEN).then_some(Kind::TldSwap);
    }
    if skeleton(a) == skeleton(b) {
        return Some(Kind::Confusable);
    }
    if alen >= p.min_len
        && blen >= p.min_len
        && alen <= MAX_EDIT_DISTANCE_LABEL_CHARS
        && blen <= MAX_EDIT_DISTANCE_LABEL_CHARS
        && alen.abs_diff(blen) <= p.max_distance
        && edit_distance(a, b) <= p.max_distance
    {
        return Some(Kind::EditDistance);
    }
    // `b` as a whole hyphen-delimited part of `a`. Comparing against `a.split('-')` would miss
    // names that contain a hyphen themselves (`acme-corp` inside `acme-corp-careers`).
    let embedded = a.starts_with(&format!("{b}-"))
        || a.ends_with(&format!("-{b}"))
        || a.contains(&format!("-{b}-"));
    if blen >= MIN_EXACT_NAME_LEN && embedded {
        return Some(Kind::EmbeddedLabel);
    }
    None
}

/// One bit per character (folded to 64): an insertion, deletion or swap of neighbours changes at
/// most one bit, a substitution at most two.
fn char_mask(name: &str) -> u64 {
    name.chars().fold(0, |m, c| m | 1 << (u32::from(c) % 64))
}

/// A list of bad (or protected) domains prepared for many comparisons.
///
/// [`Index::find`] gives the same answer as calling [`classify`] on every entry in order and
/// taking the first hit, but it only runs `classify` on entries that can possibly match. The
/// caller of a report or pre-check chooses how many links it holds, so "every host against every
/// indicator" would let one request occupy a CPU core for minutes.
pub struct Index<'a> {
    domains: &'a [String],
    params: Params,
    /// Whole domain, registrable name and folded name → positions in `domains`, ascending.
    by_domain: HashMap<&'a str, Vec<usize>>,
    by_name: HashMap<String, Vec<usize>>,
    by_skeleton: HashMap<String, Vec<usize>>,
    /// Name length in characters → (position, character mask), for the edit-distance check.
    by_len: HashMap<usize, Vec<(usize, u64)>>,
    longest_name: usize,
}

impl<'a> Index<'a> {
    pub fn new(domains: &'a [String], params: Params) -> Self {
        let mut ix = Self {
            domains,
            params,
            by_domain: HashMap::new(),
            by_name: HashMap::new(),
            by_skeleton: HashMap::new(),
            by_len: HashMap::new(),
            longest_name: 0,
        };
        for (i, d) in domains.iter().enumerate() {
            let Some(r) = split_registrable(d) else {
                continue;
            };
            let len = r.name.chars().count();
            ix.longest_name = ix.longest_name.max(r.name.len());
            ix.by_domain.entry(d).or_default().push(i);
            let folded = skeleton(&r.name);
            ix.by_skeleton.entry(folded).or_default().push(i);
            if len >= ix.params.min_len {
                let entry = (i, char_mask(&r.name));
                ix.by_len.entry(len).or_default().push(entry);
            }
            if len >= MIN_EXACT_NAME_LEN {
                ix.by_name.entry(r.name).or_default().push(i);
            }
        }
        ix
    }

    /// The first domain of the list that `host` (a display host) imitates, and how.
    pub fn find(&self, host: &str) -> Option<(&'a str, Kind)> {
        let h = split_registrable(host)?;
        let mut best: Option<(usize, Kind)> = None;
        // Tries positions (ascending) until one matches or cannot beat the best so far.
        let mut consider = |positions: &mut dyn Iterator<Item = usize>| {
            for i in positions {
                if best.is_some_and(|(b, _)| i >= b) {
                    return;
                }
                if let Some(kind) = classify(host, &self.domains[i], &self.params) {
                    best = Some((i, kind));
                    return;
                }
            }
        };
        let mut look_up = |hit: Option<&Vec<usize>>| {
            if let Some(v) = hit {
                consider(&mut v.iter().copied());
            }
        };

        for d in domain_suffixes(&h.prefix) {
            look_up(self.by_domain.get(d));
        }
        look_up(self.by_skeleton.get(&skeleton(&h.name)));
        // The name itself, and every run of its hyphen-separated parts an entry could equal.
        let name = h.name.as_str();
        let starts = std::iter::once(0).chain(name.match_indices('-').map(|(i, _)| i + 1));
        for start in starts {
            let rest = &name[start..];
            let ends = rest.match_indices('-').map(|(i, _)| i);
            for end in ends.chain([rest.len()]) {
                if end > self.longest_name {
                    break;
                }
                look_up(self.by_name.get(&rest[..end]));
            }
        }
        let len = name.chars().count();
        if len >= self.params.min_len && len <= MAX_EDIT_DISTANCE_LABEL_CHARS {
            let (mask, d) = (char_mask(name), self.params.max_distance);
            for l in len.saturating_sub(d)..=len + d {
                let near = self.by_len.get(&l).into_iter().flatten();
                consider(
                    &mut near
                        .filter(|(_, m)| (m ^ mask).count_ones() as usize <= 2 * d)
                        .map(|(i, _)| *i),
                );
            }
        }
        best.map(|(i, kind)| (self.domains[i].as_str(), kind))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The index is only a shortcut: it must agree with comparing against every entry in order.
    #[test]
    fn index_agrees_with_comparing_every_entry() {
        // xorshift: reproducible, no extra dependency
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut rnd = |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        let words = [
            "acme", "secure", "login", "rnicro", "micro", "verify", "verifyid", "evil", "c0rp",
            "corp", "corq", "еvil", "secrue", "a", "",
        ];
        let tlds = ["com", "net", "co.kr", "example", "io"];
        let mut host = |max_sub: usize| {
            let mut name = String::new();
            for _ in 0..=rnd(3) {
                name += words[rnd(words.len())];
                name += ["-", "", "-", "."][rnd(4)];
            }
            let mut h = format!("{name}{}.{}", words[rnd(words.len())], tlds[rnd(5)]);
            for _ in 0..rnd(max_sub + 1) {
                h = format!("{}.{}.{h}", words[rnd(words.len())], tlds[rnd(5)]);
            }
            h
        };
        let mut hits = 0;
        for max_distance in 0..=2 {
            for round in 0..40 {
                let p = || Params {
                    max_distance,
                    min_len: 4 + round % 4,
                };
                let list: Vec<String> = (0..30).map(|_| host(0)).collect();
                let index = Index::new(&list, p());
                for i in 0..60 {
                    // half of the hosts carry a whole listed domain in front
                    let h = match i % 2 {
                        0 => host(2),
                        _ => format!("x.{}.{}", list[i % 30], host(0)),
                    };
                    let slow = list
                        .iter()
                        .find_map(|d| classify(&h, d, &p()).map(|k| (d.as_str(), k)));
                    assert_eq!(index.find(&h), slow, "{h} against {list:?}");
                    hits += usize::from(slow.is_some());
                }
            }
        }
        assert!(hits > 1000, "the sample must exercise matches: {hits}");
    }

    const P: Params = Params {
        max_distance: 1,
        min_len: 6,
    };

    fn kind(host: &str, ioc: &str) -> Option<Kind> {
        classify(&display_host(host), &display_host(ioc), &P)
    }

    #[test]
    fn confusable_characters_are_folded() {
        assert_eq!(
            kind("micros0ft.com", "microsoft.com"),
            Some(Kind::Confusable)
        );
        assert_eq!(
            kind("rnicrosoft.com", "microsoft.com"),
            Some(Kind::Confusable)
        );
        assert_eq!(
            kind("micro-soft.net", "microsoft.com"),
            Some(Kind::Confusable)
        );
        assert_eq!(kind("paypa1.com", "paypal.com"), Some(Kind::Confusable));
        // Cyrillic е arrives as punycode in a URL host; it must be decoded before comparing.
        assert_eq!(
            kind("xn--vil-qdd.example", "evil.example"),
            Some(Kind::Confusable)
        );
        assert_eq!(display_host("xn--vil-qdd.example"), "\u{0435}vil.example");
    }

    #[test]
    fn small_edits_are_caught_on_longer_names() {
        assert_eq!(
            kind("mircosoft.com", "microsoft.com"),
            Some(Kind::EditDistance)
        ); // swap
        assert_eq!(
            kind("microsof.com", "microsoft.com"),
            Some(Kind::EditDistance)
        ); // delete
        assert_eq!(
            kind("microsooft.com", "microsoft.com"),
            Some(Kind::EditDistance)
        ); // insert
    }

    #[test]
    fn short_names_are_not_fuzzy_matched() {
        assert_eq!(kind("banks.example", "bank.example"), None);
        assert_eq!(kind("shop.example", "stop.example"), None);
        assert_eq!(kind("abcde.example", "abcdf.example"), None); // 5 < min_len 6
    }

    #[test]
    fn hyphenated_names_can_be_embedded_too() {
        assert_eq!(
            kind("acme-corp-careers.net", "acme-corp.com"),
            Some(Kind::EmbeddedLabel)
        );
        assert_eq!(
            kind("hr-acme-corp.net", "acme-corp.com"),
            Some(Kind::EmbeddedLabel)
        );
        assert_eq!(
            kind("hr-acme-corp-sso.net", "acme-corp.com"),
            Some(Kind::EmbeddedLabel)
        );
        assert_eq!(
            kind("secure-login-portal.net", "secure-login.com"),
            Some(Kind::EmbeddedLabel)
        );
        // only whole parts: `xacme-corp` is not `acme-corp` with a word added
        assert_eq!(kind("xacme-corp-hr.net", "acme-corp.com"), None);
    }

    #[test]
    fn same_name_other_suffix_and_embedded_forms() {
        assert_eq!(
            kind("secure-login.net", "secure-login.com"),
            Some(Kind::TldSwap)
        );
        assert_eq!(
            kind("verifyid-login.net", "verifyid.example"),
            Some(Kind::EmbeddedLabel)
        );
        assert_eq!(
            kind("login-verifyid.net", "verifyid.example"),
            Some(Kind::EmbeddedLabel)
        );
        assert_eq!(
            kind("verifyid.example.attacker.net", "verifyid.example"),
            Some(Kind::EmbeddedSubdomain)
        );
        assert_eq!(
            kind("login.verifyid.example.attacker.net", "verifyid.example"),
            Some(Kind::EmbeddedSubdomain)
        );
    }

    #[test]
    fn same_registered_domain_and_unrelated_hosts_are_not_lookalikes() {
        assert_eq!(kind("files.verifyid.example", "verifyid.example"), None);
        assert_eq!(kind("verifyid.example", "verifyid.example"), None);
        assert_eq!(kind("weather.example", "verifyid.example"), None);
        // a substring that is not a hyphen-delimited word is not an embedded name
        assert_eq!(kind("notverifyid.example", "verifyid.example"), None);
    }

    #[test]
    fn registrable_split_knows_two_part_suffixes() {
        let r = split_registrable("files.evil.co.kr").unwrap();
        assert_eq!(
            (r.prefix.as_str(), r.name.as_str(), r.suffix.as_str()),
            ("files", "evil", "co.kr")
        );
        let r = split_registrable("a.b.evil.example").unwrap();
        assert_eq!(
            (r.prefix.as_str(), r.name.as_str(), r.suffix.as_str()),
            ("a.b", "evil", "example")
        );
        assert!(split_registrable("localhost").is_none());
    }

    #[test]
    fn edit_distance_counts_swaps_as_one() {
        assert_eq!(edit_distance("microsoft", "mircosoft"), 1);
        assert_eq!(edit_distance("kitten", "sitting"), 3);
        assert_eq!(edit_distance("", "abc"), 3);
    }
}
