//! What a rule may look at: the context, domain facts, and host helpers.

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use url::Url;

use super::*;

/// Everything a rule may look at. Rules are pure functions of this context.
pub struct RuleContext<'a> {
    pub now: DateTime<Utc>,
    /// When the reporter says the account first contacted them, if known.
    pub contact_at: Option<DateTime<Utc>>,
    /// Normalised handle of the reported account.
    pub handle: &'a str,
    pub snapshot: &'a SnapshotInput,
    pub request_types: &'a [RequestType],
    pub attachments_received: bool,
    pub urls: &'a [String],
    pub iocs: &'a IocSet,
    /// The same profile-image hash was already seen on a *different* reported account.
    pub image_hash_seen_elsewhere: bool,
    /// Stored conversation, oldest first. Empty for a fresh report or after retention purged it.
    pub messages: &'a [ContextMessage],
    /// How many *other* reported accounts sent a near-identical inbound message template.
    pub template_reuse_accounts: u32,
    /// Registry facts about the identity and link domains (see [`lookup_domains`]), keyed by
    /// [`registrable_domain`]. Looked up before evaluation; empty when lookups are disabled.
    pub domain_checks: &'a DomainChecks,
}

/// What the domain registry says about a registered domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainStatus {
    Registered,
    /// The authoritative registry answered that the domain does not exist.
    NotFound,
    /// No answer that decides it (lookup failed, TLD without RDAP service, ...). Never a signal.
    Unknown,
}

impl DomainStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Registered => "REGISTERED",
            Self::NotFound => "NOT_FOUND",
            Self::Unknown => "UNKNOWN",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "REGISTERED" => Some(Self::Registered),
            "NOT_FOUND" => Some(Self::NotFound),
            "UNKNOWN" => Some(Self::Unknown),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DomainCheck {
    pub status: DomainStatus,
    /// Registration date from the registry, when it publishes one.
    pub registered_at: Option<DateTime<Utc>>,
    pub checked_at: DateTime<Utc>,
}

pub type DomainChecks = HashMap<String, DomainCheck>;

/// True when `host` (lowercased, with or without `[...]` IPv6 brackets) is an IP literal.
pub(crate) fn is_ip_host(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    bare.parse::<std::net::IpAddr>().is_ok()
}

/// The domain a registry knows about, in ASCII (`careers.acme.co.kr` → `acme.co.kr`,
/// `аcme.com` → `xn--cme-8cd.com`). `None` for IP addresses and single labels.
pub fn registrable_domain(domain: &str) -> Option<String> {
    let host = host_of(domain)?;
    if is_ip_host(&host) {
        return None;
    }
    let r = lookalike::split_registrable(&host)?;
    Some(format!("{}.{}", r.name, r.suffix))
}

/// Which identity claim a domain came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IdentityRole {
    SenderEmail,
    ClaimedCompany,
}

impl IdentityRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SenderEmail => "SENDER_EMAIL",
            Self::ClaimedCompany => "CLAIMED_COMPANY",
        }
    }

    pub(super) fn label(roles: &[IdentityRole]) -> &'static str {
        match roles {
            [Self::SenderEmail] => crate::tr!("발신 이메일 도메인", "sender e-mail domain"),
            [Self::ClaimedCompany] => crate::tr!("주장하는 회사 도메인", "claimed company domain"),
            _ => crate::tr!("발신·회사 도메인", "sender/company domain"),
        }
    }
}

/// Registered domains of the reported identity worth a registry lookup, with where each came
/// from. Hiring platforms and free mailboxes are skipped: their age says nothing about the contact.
pub fn identity_domains(s: &SnapshotInput) -> Vec<(String, Vec<IdentityRole>)> {
    let mut out: Vec<(String, Vec<IdentityRole>)> = Vec::new();
    let claims = [
        (s.sender_email_domain.as_deref(), IdentityRole::SenderEmail),
        (
            s.claimed_company_domain.as_deref(),
            IdentityRole::ClaimedCompany,
        ),
    ];
    for (domain, role) in claims {
        let Some(d) = domain.and_then(registrable_domain) else {
            continue;
        };
        if sender::is_shared_mail_domain(&d) {
            continue;
        }
        match out.iter_mut().find(|(x, _)| *x == d) {
            Some((_, roles)) => roles.push(role),
            None => out.push((d, vec![role])),
        }
    }
    out
}

/// At most this many link domains are asked about per report: a message pasted with dozens of
/// links must not turn one report into dozens of registry requests.
pub const MAX_LINK_DOMAINS: usize = 10;

/// Registered domains of the report's links worth a registry lookup, in first-seen order.
///
/// Skipped, because their age says nothing about the contact: the identity domains (asked about
/// already, and scored by `NET_DOMAIN_NEW`), well-known and trusted hiring/meeting platforms, URL
/// shorteners (the link leads elsewhere), and shared hosting where anyone gets a subdomain of an
/// old domain (`*.github.io`, `*.vercel.app`, ...; see [`registration::SHARED_HOSTING`]).
pub fn link_domains(urls: &[String], snapshot: &SnapshotInput) -> Vec<String> {
    let identity: Vec<String> = identity_domains(snapshot)
        .into_iter()
        .map(|(d, _)| d)
        .collect();
    let mut out: Vec<String> = Vec::new();
    for host in urls.iter().filter_map(|u| host_of(u)) {
        if ioc::is_allowed(&lookalike::display_host(&host), &[])
            || sequence::is_shortener_host(&host)
            || registration::is_shared_hosting(&host)
        {
            continue;
        }
        let Some(d) = registrable_domain(&host) else {
            continue; // IP address or not a domain
        };
        if identity.contains(&d) || out.contains(&d) {
            continue;
        }
        out.push(d);
        if out.len() == MAX_LINK_DOMAINS {
            break;
        }
    }
    out
}

/// Every domain a report needs registry answers for: the identity domains, then the link domains.
pub fn lookup_domains(snapshot: &SnapshotInput, urls: &[String]) -> Vec<String> {
    let mut out: Vec<String> = identity_domains(snapshot)
        .into_iter()
        .map(|(d, _)| d)
        .collect();
    out.extend(link_domains(urls, snapshot));
    out
}

impl RuleContext<'_> {
    /// The moment account age should be measured at: the first contact, because a fake account is
    /// usually created shortly *before* it approaches someone, not shortly before it is reported.
    /// Measuring at evaluation time would make the verdict drift as the report ages (a 5-day-old
    /// account reported four months later would look 125 days old) and make re-assessment
    /// non-reproducible. A contact time in the future is ignored.
    pub fn reference_time(&self) -> DateTime<Utc> {
        self.contact_at
            .filter(|c| *c <= self.now)
            .unwrap_or(self.now)
    }

    /// Every domain the domain rules should look at, in [`host_of`] form (lower-case, punycode):
    /// the hosts of all links, plus the domain the contact sent e-mail from. A look-alike or
    /// threat-intel domain is just as telling in a sender address as in a link.
    pub fn hosts(&self) -> Vec<(String, HostSource)> {
        let mut hosts: Vec<(String, HostSource)> = self
            .urls
            .iter()
            .filter_map(|u| host_of(u))
            .map(|h| (h, HostSource::Link))
            .collect();
        if let Some(d) = self
            .snapshot
            .sender_email_domain
            .as_deref()
            .and_then(host_of)
        {
            hosts.push((d, HostSource::SenderEmail));
        }
        hosts.sort();
        hosts.dedup();
        hosts
    }
}

/// Where a domain inspected by a domain rule came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HostSource {
    Link,
    SenderEmail,
}

impl HostSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Link => "LINK",
            Self::SenderEmail => "SENDER_EMAIL",
        }
    }

    /// "링크 도메인" / "발신 이메일 도메인" / both, for explanations.
    pub fn label(sources: impl IntoIterator<Item = HostSource>) -> &'static str {
        let mut s: Vec<HostSource> = sources.into_iter().collect();
        s.sort();
        s.dedup();
        match s.as_slice() {
            [Self::SenderEmail] => crate::tr!("발신 이메일 도메인", "sender e-mail domain"),
            [Self::Link, Self::SenderEmail] => {
                crate::tr!("링크·발신 이메일 도메인", "link and sender e-mail domains")
            }
            _ => crate::tr!("링크 도메인", "link domain"),
        }
    }
}

/// The part of a stored message that rules may inspect.
#[derive(Debug, Clone)]
pub struct ContextMessage {
    pub inbound: bool,
    pub body: String,
}

#[derive(Debug, Default, Clone)]
pub struct IocSet {
    pub domains: HashSet<String>,
    pub handles: HashSet<String>,
}

impl IocSet {
    /// Returns the matching IOC domain if `host` equals it or is a subdomain of it (the most
    /// specific one when several apply). Looks up `host` and its parent domains, so the cost does
    /// not grow with the size of the indicator list.
    pub fn match_domain(&self, host: &str) -> Option<String> {
        domain_suffixes(host)
            .find_map(|d| self.domains.get(d))
            .cloned()
    }
}

/// Longest name worth looking up in a domain list: a DNS name has at most 253 characters, which is
/// under this many bytes even when written in Unicode.
const MAX_DOMAIN_BYTES: usize = 1024;

/// `host` and each of its parent domains, longest first (`a.b.c` → `a.b.c`, `b.c`, `c`). Names no
/// domain can have are skipped, so a crafted host with thousands of labels stays cheap.
pub(super) fn domain_suffixes(host: &str) -> impl Iterator<Item = &str> {
    std::iter::once(host)
        .chain(host.match_indices('.').map(|(i, _)| &host[i + 1..]))
        .filter(|d| !d.is_empty() && d.len() <= MAX_DOMAIN_BYTES)
}

/// Lower-cased host of a url; tolerates a missing scheme.
///
/// The root-label dot is dropped: `evil.example.` and `evil.example%2e` reach the same server as
/// `evil.example`, so keeping the dot would let a trailing `.` slip past every host comparison.
pub fn host_of(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw)
        .ok()
        .filter(|u| u.host_str().is_some())
        .or_else(|| Url::parse(&format!("https://{raw}")).ok())?;
    parsed
        .host_str()
        .map(|h| h.trim_end_matches('.').to_lowercase())
        .filter(|h| !h.is_empty())
}
