pub mod advanced_rule;
pub mod geoip;
pub mod geoip_converter;
mod geoip_proto;
pub mod geosite;

use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use anyhow::Context;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::{DNSClass, RecordType};
use ipnet::IpNet;
use regex::{Regex, RegexBuilder};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::config::{self, Action, MatchOperator, PipelineConfig};

// ============================================================================
// TXT Match Mode / TXT 匹配模式
// ============================================================================

/// TXT 匹配模式 / TXT match mode
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxtMatchMode {
    /// 精确匹配 / Exact match
    Exact,
    /// 前缀匹配 / Prefix match
    Prefix,
    /// 正则匹配 / Regex match
    Regex,
}

impl TxtMatchMode {
    /// 从字符串解析匹配模式 / Parse match mode from string
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> anyhow::Result<Self> {
        match s.to_lowercase().as_str() {
            "exact" => Ok(TxtMatchMode::Exact),
            "prefix" => Ok(TxtMatchMode::Prefix),
            "regex" => Ok(TxtMatchMode::Regex),
            _ => anyhow::bail!(
                "invalid TXT match mode: {}, must be one of: exact, prefix, regex",
                s
            ),
        }
    }
}

// ============================================================================
// Domain Suffix / 域名后缀
// ============================================================================

/// 域名后缀按点分段比较：`example.com` 命中它本身和每个子域名，`.example.com` 只命中子域名，
/// `notexample.com` 两种都不命中。请求名在解析时已转小写、不带结尾的点，配置值在加载时已转小写。
/// 规则、Pipeline 入口和响应阶段的 `request_domain_suffix` 都用这一个比较，按索引查到的候选和逐条检查的规则结果一致。
///
/// Domain suffixes compare label by label: `example.com` matches itself and every subdomain,
/// `.example.com` subdomains only, and `notexample.com` matches neither. The query name is lowercased
/// without a trailing dot when parsed, and the configured value is lowercased when loaded. Rules,
/// pipeline selectors and the response-phase `request_domain_suffix` all use this one comparison, so a
/// rule found through an index and a rule checked one by one agree.
#[inline]
pub(crate) fn domain_suffix_matches(qname: &str, suffix: &str) -> bool {
    if suffix.is_empty() || suffix.starts_with('.') {
        return qname.ends_with(suffix);
    }
    qname
        .strip_suffix(suffix)
        .is_some_and(|head| head.is_empty() || head.ends_with('.'))
}

/// 后缀索引的键：查找时从整个请求名开始，每次去掉最左边一段，所以键里不带开头的点。
/// 带点的值（只命中子域名）同样能被查到，是否命中本身交给 [`domain_suffix_matches`]。
///
/// The suffix index key. A lookup starts from the whole query name and drops the leftmost label each
/// step, so a key carries no leading dot. A dotted value (subdomains only) is found the same way, and
/// [`domain_suffix_matches`] then decides whether the name itself counts.
#[inline]
pub(crate) fn domain_suffix_index_key(suffix: &str) -> &str {
    suffix.strip_prefix('.').unwrap_or(suffix)
}

// ============================================================================
// Matcher Helper Functions / 匹配器辅助函数
// ============================================================================

/// GeoIP/GeoSite 匹配器辅助函数 / Helper functions for GeoIP/GeoSite matchers
///
/// 这些函数提供可复用的匹配逻辑，避免在多个匹配器中重复代码。
/// These functions provide reusable matching logic to avoid duplication across multiple matchers.
mod matcher_helpers {
    use super::*;

    /// 检查 IP 是否匹配指定的 GeoIP 标签列表（大小写不敏感）
    /// Check whether an IP matches the specified GeoIP tags (case insensitive)
    ///
    /// # 参数 / Parameters
    /// - `manager`: GeoIpManager 引用 / GeoIpManager reference
    /// - `ip`: 要检查的 IP 地址 / IP address to check
    /// - `country_codes`: 允许的国家代码或命名标签 / Allowed country codes or named tags
    ///
    /// # 返回 / Returns
    /// - `true`: IP 属于指定的国家之一 / IP belongs to one of the specified countries
    /// - `false`: IP 不属于任何指定的国家 / IP does not belong to any specified country
    #[inline]
    pub fn match_geoip_country(
        manager: &crate::matcher::geoip::GeoIpManager,
        ip: IpAddr,
        country_codes: &[Arc<str>],
    ) -> bool {
        manager.matches_any_tag(ip, country_codes)
    }

    /// 检查域名是否属于指定的 GeoSite 分类
    /// Check if domain belongs to the specified GeoSite category
    ///
    /// # 参数 / Parameters
    /// - `manager`: GeoSiteManager 引用 / GeoSiteManager reference
    /// - `domain`: 要检查的域名 / Domain to check
    /// - `tag`: GeoSite 标签 / GeoSite tag
    ///
    /// # 返回 / Returns
    /// - `true`: 域名属于该分类 / Domain belongs to the category
    /// - `false`: 域名不属于该分类 / Domain does not belong to the category
    #[inline]
    pub fn match_geosite(
        manager: &crate::matcher::geosite::GeoSiteManager,
        domain: &str,
        tag: &str,
    ) -> bool {
        manager.matches(tag, domain)
    }

    fn svc_param_ips_match<F>(
        svc_params: &[(
            hickory_proto::rr::rdata::svcb::SvcParamKey,
            hickory_proto::rr::rdata::svcb::SvcParamValue,
        )],
        has_ip: &mut bool,
        predicate: &mut F,
    ) -> bool
    where
        F: FnMut(IpAddr) -> bool,
    {
        use hickory_proto::rr::rdata::svcb::SvcParamValue;

        let mut has_hint = false;
        let mut matched = false;
        for (_, value) in svc_params {
            match value {
                SvcParamValue::Ipv4Hint(hints) => {
                    for hint in &hints.0 {
                        has_hint = true;
                        matched |= predicate(IpAddr::V4(hint.0));
                    }
                }
                SvcParamValue::Ipv6Hint(hints) => {
                    for hint in &hints.0 {
                        has_hint = true;
                        matched |= predicate(IpAddr::V6(hint.0));
                    }
                }
                _ => {}
            }
        }
        *has_ip |= has_hint;
        !has_hint || matched
    }

    /// Apply a predicate to direct addresses or any alternative HTTPS/SVCB IP hint.
    pub fn all_rdata_ips_match<F>(
        data: &hickory_proto::rr::RData,
        has_ip: &mut bool,
        predicate: &mut F,
    ) -> bool
    where
        F: FnMut(IpAddr) -> bool,
    {
        use hickory_proto::rr::RData;

        match data {
            RData::A(address) => {
                *has_ip = true;
                predicate(IpAddr::V4(address.0))
            }
            RData::AAAA(address) => {
                *has_ip = true;
                predicate(IpAddr::V6(address.0))
            }
            RData::SVCB(svcb) => svc_param_ips_match(&svcb.svc_params, has_ip, predicate),
            RData::HTTPS(https) => svc_param_ips_match(&https.svc_params, has_ip, predicate),
            _ => true,
        }
    }

    pub fn rdata_has_matching_ip<F>(data: &hickory_proto::rr::RData, predicate: &mut F) -> bool
    where
        F: FnMut(IpAddr) -> bool,
    {
        let mut has_ip = false;
        all_rdata_ips_match(data, &mut has_ip, predicate) && has_ip
    }

    /// 检查响应消息中是否有任意 IP 匹配指定的 CIDR 列表
    /// Check if any IP in response message matches the specified CIDR list
    ///
    /// # 参数 / Parameters
    /// - `msg`: DNS 响应消息 / DNS response message
    /// - `nets`: CIDR 网络列表 / CIDR network list
    ///
    /// # 返回 / Returns
    /// - `true`: 至少有一个 IP 匹配 / At least one IP matches
    /// - `false`: 没有IP匹配 / No IP matches
    pub fn any_ip_matches_nets(msg: &Message, nets: &[IpNet]) -> bool {
        let mut matches_net = |ip| nets.iter().any(|net| net.contains(&ip));

        // Check Answer first, then Additionals. HTTPS/SVCB hints are part of their RDATA.
        msg.answers
            .iter()
            .any(|record| rdata_has_matching_ip(&record.data, &mut matches_net))
            || msg
                .additionals
                .iter()
                .any(|record| rdata_has_matching_ip(&record.data, &mut matches_net))
    }
}

// ============================================================================
// Runtime Pipeline Configuration / 运行时 Pipeline 配置
// ============================================================================

#[derive(Debug, Clone)]
pub struct RuntimePipelineConfig {
    pub settings: config::GlobalSettings,
    pub pipeline_select: Vec<RuntimePipelineSelectRule>,
    pub pipelines: Vec<RuntimePipeline>,
    /// O(1) pipeline lookup index: pipeline_id -> index in pipelines / O(1) 管道查找索引：pipeline_id -> pipelines 中的索引
    pub pipeline_id_index: FxHashMap<Arc<str>, usize>,
}

#[derive(Debug, Clone)]
pub struct RuntimePipeline {
    pub id: Arc<str>,
    pub rules: Vec<RuntimeRule>,
    /// 是否包含依赖客户端 IP 的匹配规则 / Whether it contains rules that match based on client IP
    pub uses_client_ip: bool,
    /// How the answer can depend on the requester: through this pipeline's rules,
    /// the rules along the response-jump paths its answer checks start, and, when
    /// an answer check continues, the pipelines its rules jump to. Response cache,
    /// inflight and rule cache keys tell requesters apart by it.
    /// 应答如何取决于请求方：来自本 pipeline 的规则、它的回答检查开始的响应跳转路径上的
    /// 规则，以及回答检查会 continue 时它的规则跳到的 pipeline。响应缓存、inflight 和
    /// 规则缓存的键按它区分请求方。
    pub requester: RequesterScope,
    /// What this pipeline's own request matchers tell requesters apart by. A rule
    /// decision depends on nothing else, so the rule cache keys on it.
    /// 本 pipeline 自己的请求匹配器区分请求方的依据。规则决策只取决于它，所以规则
    /// 缓存按它区分。
    pub rule_requester: RequesterScope,
    /// Pipeline 级 ECS 配置（缓存隔离维度）/ Pipeline-level ECS config (cache isolation dimension)
    pub ecs: Option<crate::config::EcsMode>,
    /// Pipeline 内是否有 action 使用了 ECS 配置 / Whether any action in this pipeline uses ECS config
    pub uses_ecs: bool,
    // Indices for O(1) lookup
    // 完全域名匹配索引（最高优先级）/ Exact domain match index (highest priority)
    pub domain_exact_index: FxHashMap<Arc<str>, Vec<usize>>,
    // Maps domain suffix -> list of rule indices that MUST be checked
    pub domain_suffix_index: FxHashMap<Arc<str>, Vec<usize>>,
    // Maps query type -> list of rule indices (高频过滤条件 / High-frequency filter)
    pub query_type_index: FxHashMap<RecordType, Vec<usize>>,
    // Rules that are NOT indexed by domain (must always be checked)
    pub always_check_rules: Vec<usize>,
}

/// Who is asking, as far as rules can tell.
/// 规则能分辨的请求方。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Requester {
    /// The client's address / 客户端地址
    pub address: IpAddr,
    /// Whether the query carries EDNS / 查询是否带 EDNS
    pub edns: bool,
}

/// One way a pipeline's rules can tell requesters apart.
/// 管道的规则区分请求方的一种依据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequesterTest {
    /// `client_ip`: whether the address is in the network / 地址是否在该网段内
    InNet(IpNet),
    /// `geoip_private`: whether the address is private / 地址是否私有
    Private,
    /// `geoip_country`: whether the address's GeoIP country or tag is one of these
    /// 地址的 GeoIP 国家或标签是否在其中
    Country(Vec<Arc<str>>),
    /// `edns_present`, and `response_edns_present`, since an upstream answers with
    /// EDNS when it is asked with it: whether the query carries EDNS
    /// `edns_present`，以及 `response_edns_present`（上游被带着 EDNS 询问时才带着 EDNS
    /// 回答）：查询是否带 EDNS
    Edns,
    /// ECS derived from the client: the subnet sent at these prefixes, none for a
    /// private address / 取自客户端的 ECS：按这些前缀发送的子网，私有地址不发送
    Subnet { prefix_v4: u8, prefix_v6: u8 },
}

impl RequesterTest {
    fn hash_outcome<H: Hasher>(
        &self,
        requester: Requester,
        geoip_manager: Option<&Arc<crate::lock::RwLock<geoip::GeoIpManager>>>,
        hasher: &mut H,
    ) {
        match self {
            Self::InNet(net) => net.contains(&requester.address).hash(hasher),
            Self::Private => geoip::is_private_ip(requester.address).hash(hasher),
            Self::Country(codes) => geoip_manager
                .is_some_and(|manager| {
                    matcher_helpers::match_geoip_country(&manager.read(), requester.address, codes)
                })
                .hash(hasher),
            Self::Edns => requester.edns.hash(hasher),
            Self::Subnet {
                prefix_v4,
                prefix_v6,
            } => {
                let mode = config::EcsMode::FromClientIp {
                    prefix_v4: *prefix_v4,
                    prefix_v6: *prefix_v6,
                };
                match crate::ecs::EcsKey::from_pipeline_config(&mode, requester.address) {
                    Some(subnet) => {
                        hasher.write_u8(1);
                        subnet.hash_into(hasher);
                    }
                    None => hasher.write_u8(0),
                }
            }
        }
    }
}

/// How a pipeline's answer can depend on the requester: the tests its rules,
/// and the rules a request may run before it answers, tell requesters apart by.
/// Those rules treat two requesters alike when every test does, so the two can
/// share cache and inflight entries.
/// 管道的应答如何取决于请求方：它的规则、以及请求在应答之前可能运行的规则，用来区分
/// 请求方的各项依据。每项依据都一样对待两个请求方时，这些规则对它们也一样，二者可以
/// 共用缓存和 inflight 条目。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequesterScope {
    tests: Vec<RequesterTest>,
}

impl RequesterScope {
    /// The tests, in a fixed order / 各项依据，顺序固定
    pub fn tests(&self) -> &[RequesterTest] {
        &self.tests
    }

    fn add(&mut self, test: RequesterTest) {
        if !self.tests.contains(&test) {
            self.tests.push(test);
        }
    }

    fn extend(&mut self, other: &Self) {
        for test in &other.tests {
            self.add(test.clone());
        }
    }

    /// The requester's part of a key: how each test judges `requester`. Empty
    /// for a scope without tests.
    /// 键里属于请求方的部分：每项依据对 `requester` 的判定。没有依据时为空。
    pub fn key(
        &self,
        requester: Requester,
        geoip_manager: Option<&Arc<crate::lock::RwLock<geoip::GeoIpManager>>>,
    ) -> RequesterKey {
        if self.tests.is_empty() {
            return RequesterKey::NONE;
        }
        let mut hasher = rustc_hash::FxHasher::default();
        for test in &self.tests {
            test.hash_outcome(requester, geoip_manager, &mut hasher);
        }
        RequesterKey {
            class: Some(hasher.finish()),
            address: None,
        }
    }
}

/// The requester's part of a response cache, inflight or rule cache key. Empty
/// for a pipeline whose answer does not depend on the requester, so its keys
/// stay as they were.
/// 响应缓存、inflight 和规则缓存键里属于请求方的部分。应答与请求方无关的 pipeline
/// 这里为空，键保持原样。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RequesterKey {
    /// How the scope's tests judge the requester / 范围内各项依据对请求方的判定
    pub class: Option<u64>,
    /// The client address itself, which only the rule cache adds, and only with
    /// background refresh on, as it did before scopes existed
    /// 客户端地址本身：只有规则缓存在开着后台刷新时加入，与引入范围之前一样
    pub address: Option<IpAddr>,
}

impl RequesterKey {
    /// No requester facts / 不含请求方信息
    pub const NONE: Self = Self {
        class: None,
        address: None,
    };

    /// The key of a request on the response-jump path. That path forwards the
    /// packet the forward before the jump sent, with `carried` as its ECS, while
    /// a request that entered the pipeline otherwise sends a packet the
    /// pipeline's own forwards prepare, so the two never share entries.
    /// 响应跳转路径上的请求所用的键。跳转路径转发的是跳转前那次转发发出的包，`carried`
    /// 是它的 ECS；以别的方式进入 pipeline 的请求发出的是本 pipeline 自己的转发准备的包，
    /// 所以两者从不共用条目。
    pub fn on_response_jump_path(self, carried: Option<&crate::ecs::EcsKey>) -> Self {
        let mut hasher = rustc_hash::FxHasher::default();
        hasher.write_u8(b'J');
        self.class.hash(&mut hasher);
        match carried {
            Some(carried) => {
                hasher.write_u8(1);
                carried.hash_into(&mut hasher);
            }
            None => hasher.write_u8(0),
        }
        Self {
            class: Some(hasher.finish()),
            ..self
        }
    }

    pub fn hash_into<H: Hasher>(&self, hasher: &mut H) {
        if let Some(class) = self.class {
            hasher.write_u8(1);
            class.hash(hasher);
        }
        if let Some(address) = self.address {
            hasher.write_u8(2);
            address.hash(hasher);
        }
    }
}

/// What a pipeline's rules tell requesters apart by, each part for one use
/// below / 一个 pipeline 的规则区分请求方的依据，按下面的用途分开
struct RuleReads {
    /// Request matchers / 请求匹配器
    request_matchers: RequesterScope,
    /// Request and response matchers / 请求匹配器和响应匹配器
    matchers: RequesterScope,
    /// ECS from the client that its forwards send, which the pipeline's own
    /// `ecs` does not already key as finely
    /// 转发发送的取自客户端的 ECS，且 pipeline 自己的 `ecs` 没有按同样细的子网区分
    unkeyed_subnets: RequesterScope,
    /// Every ECS from the client that its forwards send, keyed or not
    /// 转发发送的每种取自客户端的 ECS，不论是否已区分
    forward_subnets: RequesterScope,
    /// Pipelines its answer checks jump to / 回答检查跳到的 pipeline
    response_jumps: Vec<Arc<str>>,
    /// Pipelines its rules jump to / 规则跳到的 pipeline
    request_jumps: Vec<Arc<str>>,
    /// Pipelines its rules or answer checks jump to / 规则或回答检查跳到的 pipeline
    jumps: Vec<Arc<str>>,
    /// Whether an answer check continues / 是否有回答检查会 continue
    continues: bool,
}

impl RuleReads {
    fn of(rules: &[RuntimeRule], keyed_ecs: Option<&config::EcsMode>) -> Self {
        let mut reads = Self {
            request_matchers: RequesterScope::default(),
            matchers: RequesterScope::default(),
            unkeyed_subnets: RequesterScope::default(),
            forward_subnets: RequesterScope::default(),
            response_jumps: Vec::new(),
            request_jumps: Vec::new(),
            jumps: Vec::new(),
            continues: false,
        };
        let mut answer_edns = false;
        for rule in rules {
            for m in &rule.matchers {
                let test = match &m.matcher {
                    RuntimeMatcher::ClientIp { net } => RequesterTest::InNet(*net),
                    RuntimeMatcher::GeoipPrivate { .. } => RequesterTest::Private,
                    RuntimeMatcher::GeoipCountry { country_codes } => {
                        RequesterTest::Country(country_codes.clone())
                    }
                    RuntimeMatcher::EdnsPresent { .. } => RequesterTest::Edns,
                    _ => continue,
                };
                reads.request_matchers.add(test);
            }
            answer_edns |= rule.response_matchers.iter().any(|m| {
                matches!(
                    m.matcher,
                    RuntimeResponseMatcher::ResponseEdnsPresent { .. }
                )
            });
            // Response actions forward without ECS of their own, so only the rule's
            // own forward sends any / 响应动作转发时不加自己的 ECS，只有规则自己的转发会发送
            for action in &rule.actions {
                if let Action::Forward {
                    ecs:
                        Some(config::EcsMode::FromClientIp {
                            prefix_v4,
                            prefix_v6,
                        }),
                    ..
                } = action
                {
                    let test = RequesterTest::Subnet {
                        prefix_v4: *prefix_v4,
                        prefix_v6: *prefix_v6,
                    };
                    let keyed = matches!(
                        keyed_ecs,
                        Some(config::EcsMode::FromClientIp { prefix_v4: v4, prefix_v6: v6 })
                            if v4 >= prefix_v4 && v6 >= prefix_v6
                    );
                    if !keyed {
                        reads.unkeyed_subnets.add(test.clone());
                    }
                    reads.forward_subnets.add(test);
                }
            }
            reads.continues |= rule
                .response_actions_on_match
                .iter()
                .chain(&rule.response_actions_on_miss)
                .any(|action| matches!(action, Action::Continue));
            let jump_target = |action: &Action| match action {
                Action::JumpToPipeline { pipeline } => Some(Arc::<str>::from(pipeline.as_str())),
                _ => None,
            };
            for target in rule
                .response_actions_on_match
                .iter()
                .chain(&rule.response_actions_on_miss)
                .filter_map(jump_target)
            {
                reads.response_jumps.push(target.clone());
                reads.jumps.push(target);
            }
            for target in rule.actions.iter().filter_map(jump_target) {
                reads.request_jumps.push(target.clone());
                reads.jumps.push(target);
            }
        }
        reads.matchers = reads.request_matchers.clone();
        if answer_edns {
            reads.matchers.add(RequesterTest::Edns);
        }
        reads
    }
}

/// Every pipeline reachable from `starts` by `jump_to_pipeline`, in rule actions
/// or answer checks, `starts` included / 从 `starts` 经规则动作或回答检查里的
/// `jump_to_pipeline` 能到达的每个 pipeline，含 `starts` 本身
fn reachable_pipelines(
    reads: &[RuleReads],
    index: &FxHashMap<Arc<str>, usize>,
    starts: impl IntoIterator<Item = usize>,
) -> Vec<usize> {
    let mut seen = vec![false; reads.len()];
    let mut stack: Vec<usize> = starts.into_iter().collect();
    let mut reached = Vec::new();
    while let Some(idx) = stack.pop() {
        if std::mem::replace(&mut seen[idx], true) {
            continue;
        }
        reached.push(idx);
        stack.extend(
            reads[idx]
                .jumps
                .iter()
                .filter_map(|target| index.get(target).copied()),
        );
    }
    reached
}

/// Each pipeline's scope (see `RuntimePipeline::requester`) / 每个 pipeline 的范围
fn requester_scopes(
    reads: &[RuleReads],
    index: &FxHashMap<Arc<str>, usize>,
) -> Vec<RequesterScope> {
    (0..reads.len())
        .map(|idx| {
            let mut scope = reads[idx].matchers.clone();
            scope.extend(&reads[idx].unkeyed_subnets);
            // After a forward, an answer check may jump, and the request runs the
            // rules along the jump path before its waiters take the answer.
            // Forwards there send the packet as it is (keys on that path carry
            // its ECS, see `RequesterKey::on_response_jump_path`), so only
            // matchers count.
            // 转发之后回答检查可能跳转，请求在等待者拿到应答之前运行跳转路径上的规则。
            // 那里的转发原样发送包（那条路径上的键带着它的 ECS，见
            // `RequesterKey::on_response_jump_path`），所以只有匹配器计入。
            let targets = reads[idx]
                .response_jumps
                .iter()
                .filter_map(|target| index.get(target).copied());
            for reached in reachable_pipelines(reads, index, targets) {
                scope.extend(&reads[reached].matchers);
            }
            // After an answer check continues, the request keeps its entry for the
            // rest of the decision loop (see `ForwardDecisionContext::held_inflight`)
            // and its waiters take the final answer. The rest of the pipeline and
            // the pipelines it jumps to may decide that answer, and forwards there
            // send their own ECS, which this pipeline's key does not carry.
            // 回答检查 continue 之后，请求在决策循环余下的部分一直持有条目（见
            // `ForwardDecisionContext::held_inflight`），等待者拿到最终应答。这个应答可能由
            // pipeline 余下的规则和它跳到的 pipeline 决定，而那里的转发发送自己的 ECS，
            // 本 pipeline 的键并不带着。
            if reads[idx].continues {
                let targets = reads[idx]
                    .request_jumps
                    .iter()
                    .filter_map(|target| index.get(target).copied());
                for reached in reachable_pipelines(reads, index, targets) {
                    scope.extend(&reads[reached].matchers);
                    scope.extend(&reads[reached].forward_subnets);
                }
            }
            scope
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct RuntimeRule {
    pub name: Arc<str>,
    #[allow(dead_code)]
    pub matcher_operator: MatchOperator,
    pub matchers: Vec<RuntimeMatcherWithOp>,
    pub actions: Vec<Action>,
    pub response_matchers: Vec<RuntimeResponseMatcherWithOp>,
    pub response_matcher_operator: MatchOperator,
    pub response_actions_on_match: Vec<Action>,
    pub response_actions_on_miss: Vec<Action>,
    /// Pre-computed merge result for multiple Forward actions (None if <=1 Forward action).
    /// 多个 Forward action 的预计算合并结果（<=1 个 Forward 时为 None）。
    pub merged_forward: Option<config::MergedForward>,
}

#[derive(Debug, Clone)]
pub struct RuntimePipelineSelectRule {
    pub pipeline: String,
    pub matchers: Vec<RuntimePipelineSelectorMatcherWithOp>,
    #[allow(dead_code)]
    pub matcher_operator: MatchOperator,
}

#[derive(Debug, Clone)]
pub enum RuntimeMatcher {
    Any,
    DomainExact { value: Arc<str> },
    DomainSuffix { value: Arc<str> },
    ClientIp { net: IpNet },
    DomainRegex { regex: Regex },
    GeoipCountry { country_codes: Vec<Arc<str>> },
    GeoipPrivate { expect: bool },
    Qclass { value: DNSClass },
    EdnsPresent { expect: bool },
    GeoSite { tag: Arc<str> },
    GeoSiteNot { tag: Arc<str> },
    Qtype { value: RecordType },
}

#[derive(Debug, Clone)]
pub struct RuntimeMatcherWithOp {
    pub operator: MatchOperator,
    pub matcher: RuntimeMatcher,
}

#[derive(Debug, Clone)]
pub enum RuntimePipelineSelectorMatcher {
    ListenerLabel { value: Arc<str> },
    ClientIp { net: IpNet },
    DomainSuffix { value: Arc<str> },
    DomainRegex { regex: Regex },
    Any,
    Qclass { value: DNSClass },
    EdnsPresent { expect: bool },
    GeoSite { tag: Arc<str> },
    GeoSiteNot { tag: Arc<str> },
    GeoipCountry { country_codes: Vec<Arc<str>> },
    GeoipPrivate { expect: bool },
    Qtype { value: RecordType },
}

#[derive(Debug, Clone)]
pub struct RuntimePipelineSelectorMatcherWithOp {
    pub operator: MatchOperator,
    pub matcher: RuntimePipelineSelectorMatcher,
}

#[derive(Debug, Clone)]
pub enum RuntimeResponseMatcher {
    UpstreamEquals {
        value: Arc<str>,
    },
    RequestDomainSuffix {
        value: Arc<str>,
    },
    RequestDomainRegex {
        regex: Regex,
    },
    ResponseUpstreamIp {
        nets: Vec<IpNet>,
    },
    /// Match Answer A/AAAA addresses and HTTPS/SVCB IP hints.
    ResponseAnswerIp {
        nets: Vec<IpNet>,
    },
    /// 匹配 Answer 中第一个记录的记录类型 / Match the record type of the first record in the Answer
    ResponseType {
        value: RecordType,
    },
    /// 匹配响应码 / Match the response code
    /// `Some(rc)` 精确匹配指定响应码；`None` 表示"OTHER"回退，匹配任何非标准响应码
    /// `Some(rc)` for exact match; `None` for "OTHER" fallback matching any non-standard rcode
    ResponseRcode {
        value: Option<ResponseCode>,
    },
    ResponseQclass {
        value: DNSClass,
    },
    ResponseEdnsPresent {
        expect: bool,
    },
    /// 匹配响应中 IP 的 GeoIP 国家代码或命名标签 / Match GeoIP country codes or named tags of response IPs
    ResponseAnswerIpGeoipCountry {
        country_codes: Vec<Arc<str>>,
    },
    /// 匹配响应中 IP 是否为私有 IP / Match whether IPs in response are private
    ResponseAnswerIpGeoipPrivate {
        expect: bool,
    },
    /// 匹配响应中的请求域名是否属于指定 GeoSite 分类 / Match if request domain in response belongs to specified GeoSite category
    ResponseRequestDomainGeoSite {
        value: Arc<str>,
    },
    /// 匹配响应中的请求域名是否不属于指定 GeoSite 分类 / Match if request domain in response does NOT belong to specified GeoSite category
    ResponseRequestDomainGeoSiteNot {
        value: Arc<str>,
    },
    /// 匹配响应中的 TXT 记录内容 / Match TXT record content in response
    ResponseTxtContent {
        mode: TxtMatchMode,
        value: Arc<str>,
        regex: Option<Regex>,
    },
}

#[derive(Debug, Clone)]
pub struct RuntimeResponseMatcherWithOp {
    pub operator: MatchOperator,
    pub matcher: RuntimeResponseMatcher,
}

impl RuntimePipelineConfig {
    pub fn from_config(cfg: PipelineConfig) -> anyhow::Result<Self> {
        // Validate cache_capacity configuration
        if cfg.settings.cache_capacity == 0 {
            anyhow::bail!("cache_capacity must be greater than 0");
        }
        // cache_max_ttl = 0 会让每条应答的缓存 TTL 归零，等于静默关掉缓存，
        // 与 cache_capacity = 0 同样不是有效配置。
        // cache_max_ttl = 0 clamps every entry's TTL to zero, silently disabling
        // the cache, which is no more a valid configuration than cache_capacity = 0.
        if cfg.settings.cache_max_ttl == 0 {
            anyhow::bail!("cache_max_ttl must be greater than 0");
        }
        // 阈值是条目 TTL 的百分比，刷新条件是剩余 TTL 低于它。取 100 时阈值等于
        // 条目自身的 TTL，任何时间一过就满足，和超过 100 一样每次缓存命中都触发
        // 后台刷新，上游负载等于客户端负载；要关闭刷新请用 cache_background_refresh。
        // The threshold is a percentage of the entry's TTL and a refresh happens
        // once the remaining TTL falls below it. At 100 the threshold equals the
        // entry's own TTL, so any elapsed time satisfies it and, like a value
        // above 100, every cache hit triggers a refresh and the upstream carries
        // the client's full load. Use cache_background_refresh to turn it off.
        if cfg.settings.cache_refresh_threshold_percent >= 100 {
            anyhow::bail!(
                "cache_refresh_threshold_percent must be below 100 (at 100 every cache hit refreshes upstream), got {}",
                cfg.settings.cache_refresh_threshold_percent
            );
        }
        // upstream_timeout_ms = 0 让每次上游请求在发出的同一刻就超时，任何查询
        // 都不可能拿到应答。它没有"不限时"的含义，那是 request_timeout_ms 留空
        // 时的自动推导在管的事。
        // upstream_timeout_ms = 0 expires every upstream request the instant it
        // is issued, so no query can ever be answered. It does not mean "no
        // limit"; leaving request_timeout_ms unset is what derives a budget.
        if cfg.settings.upstream_timeout_ms == 0 {
            anyhow::bail!("upstream_timeout_ms must be greater than 0");
        }
        // 三个 permits 设置必须能构成一条可用的调整区间：初始值是起点，
        // adjust 在 [min, max] 之间上下爬。初始值落在区间外时流控从一开始就
        // 停在一个自己永远调不回去的位置，所以三者一起校验，而不是只看
        // min <= max ——那样会漏掉初始值。
        // The three permit settings have to form a usable range: the initial
        // value is where the climb starts and adjust moves inside [min, max].
        // An initial value outside that range parks flow control where it can
        // never return from, so all three are checked together rather than just
        // min <= max, which would miss the initial value.
        if cfg.settings.flow_control_enabled {
            let min = cfg.settings.flow_control_min_permits;
            let initial = cfg.settings.flow_control_initial_permits;
            let max = cfg.settings.flow_control_max_permits;
            if !(min <= initial && initial <= max) {
                anyhow::bail!(
                    "flow control permits must satisfy flow_control_min_permits <= flow_control_initial_permits <= flow_control_max_permits, got {min} <= {initial} <= {max}"
                );
            }
        }
        let shards = cfg.settings.dashmap_shards;
        if shards > 0 && !shards.is_power_of_two() {
            anyhow::bail!("dashmap_shards must be a power of two");
        }
        if cfg.settings.cache_capacity > 1_000_000 {
            tracing::warn!(
                cache_capacity = cfg.settings.cache_capacity,
                "cache_capacity is very large, may cause high memory usage"
            );
        }

        // ✅ 验证超时配置的合理性
        // ✅ Validate timeout configuration sanity
        cfg.settings
            .validate_timeouts()
            .context("validate timeout configuration")?;

        let mut pipelines = Vec::new();
        // What each pipeline's rules tell requesters apart by / 每个 pipeline 的规则区分请求方的依据
        let mut reads = Vec::new();
        for p in cfg.pipelines {
            let mut rules = Vec::new();
            for r in p.rules {
                let mut matchers = Vec::new();
                let mut matchers_all_default = true;
                for m in r.matchers {
                    if m.operator != MatchOperator::And {
                        matchers_all_default = false;
                    }
                    matchers.push(RuntimeMatcherWithOp {
                        operator: m.operator,
                        matcher: RuntimeMatcher::from_config(m.matcher)?,
                    });
                }
                if matchers_all_default
                    && !matchers.is_empty()
                    && r.matcher_operator != MatchOperator::And
                {
                    for m in &mut matchers {
                        m.operator = r.matcher_operator;
                    }
                }

                let mut response_matchers = Vec::new();
                let mut resp_all_default = true;
                for rm in r.response_matchers {
                    if rm.operator != MatchOperator::And {
                        resp_all_default = false;
                    }
                    response_matchers.push(RuntimeResponseMatcherWithOp {
                        operator: rm.operator,
                        matcher: RuntimeResponseMatcher::from_config(rm.matcher)?,
                    });
                }
                if resp_all_default
                    && !response_matchers.is_empty()
                    && r.response_matcher_operator != MatchOperator::And
                {
                    for rm in &mut response_matchers {
                        rm.operator = r.response_matcher_operator;
                    }
                }
                rules.push(RuntimeRule {
                    name: Arc::from(r.name),
                    matcher_operator: r.matcher_operator,
                    matchers,
                    actions: r.actions,
                    response_matchers,
                    response_matcher_operator: r.response_matcher_operator,
                    response_actions_on_match: r.response_actions_on_match,
                    response_actions_on_miss: r.response_actions_on_miss,
                    merged_forward: r.merged_forward,
                });
            }

            // Build Indices - 优化：索引所有可索引的匹配器，而不只是第一个
            // Build Indices - Optimized: index all indexable matchers, not just the first one
            let mut domain_suffix_index: FxHashMap<Arc<str>, Vec<usize>> = FxHashMap::default();
            let mut domain_exact_index: FxHashMap<Arc<str>, Vec<usize>> = FxHashMap::default();
            let mut query_type_index: FxHashMap<RecordType, Vec<usize>> = FxHashMap::default();
            let mut always_check_rules = Vec::new();

            for (idx, rule) in rules.iter().enumerate() {
                let mut indexed = false;

                // 性能优化：只在 AND 链中索引，OR 链放入 always_check
                // Performance optimization: only index in AND chains, put OR chains in always_check
                if rule.matcher_operator == MatchOperator::And {
                    // 索引所有可索引的匹配器 / Index all indexable matchers
                    for m in &rule.matchers {
                        match &m.matcher {
                            RuntimeMatcher::DomainExact { value } => {
                                domain_exact_index
                                    .entry(value.clone())
                                    .or_default()
                                    .push(idx);
                                indexed = true;
                            }
                            RuntimeMatcher::DomainSuffix { value } => {
                                let key = domain_suffix_index_key(value);
                                if !key.is_empty() {
                                    domain_suffix_index
                                        .entry(Arc::from(key))
                                        .or_default()
                                        .push(idx);
                                    indexed = true;
                                }
                            }
                            RuntimeMatcher::DomainRegex { .. }
                            | RuntimeMatcher::ClientIp { .. }
                            | RuntimeMatcher::GeoipCountry { .. }
                            | RuntimeMatcher::GeoipPrivate { .. }
                            | RuntimeMatcher::GeoSite { .. }
                            | RuntimeMatcher::GeoSiteNot { .. }
                            | RuntimeMatcher::EdnsPresent { .. } => {
                                // 这些匹配器无法基于域名/类型索引，跳过
                                // These matchers cannot be indexed by domain/type, skip
                            }
                            RuntimeMatcher::Qtype { value } => {
                                query_type_index.entry(*value).or_default().push(idx);
                                indexed = true;
                            }
                            RuntimeMatcher::Qclass { .. } => {
                                // Qclass 通常固定为 IN，索引价值不大
                                // Qclass is usually IN, indexing provides little value
                            }
                            RuntimeMatcher::Any => {
                                // Any 匹配所有域名，不适合索引
                                // Any matches all domains, not suitable for indexing
                            }
                        }
                    }
                }

                if !indexed {
                    always_check_rules.push(idx);
                }
            }

            // 合并索引：_domain_exact 和 _query_type 可以直接使用
            // Merge indices: _domain_exact and _query_type can be used directly
            // 注意：当前实现只使用了 domain_suffix_index，未来可以扩展使用其他索引
            // Note: current implementation only uses domain_suffix_index, can be extended to use other indices

            let mut pipeline_uses_client_ip = false;
            let mut pipeline_uses_geoip = false;
            let mut pipeline_uses_geosite = false;
            for r in &rules {
                for m in &r.matchers {
                    if matches!(m.matcher, RuntimeMatcher::ClientIp { .. }) {
                        pipeline_uses_client_ip = true;
                        break;
                    }
                    if matches!(
                        m.matcher,
                        RuntimeMatcher::GeoipCountry { .. } | RuntimeMatcher::GeoipPrivate { .. }
                    ) {
                        pipeline_uses_geoip = true;
                    }
                    if matches!(
                        m.matcher,
                        RuntimeMatcher::GeoSite { .. } | RuntimeMatcher::GeoSiteNot { .. }
                    ) {
                        pipeline_uses_geosite = true;
                    }
                }
                if pipeline_uses_client_ip && pipeline_uses_geoip && pipeline_uses_geosite {
                    break;
                }
            }

            // Detect ECS usage: check if any Forward action has ecs configured
            // 检测 ECS 使用：检查是否有 Forward action 配置了 ecs
            let pipeline_uses_ecs = rules.iter().any(|r| {
                r.actions
                    .iter()
                    .any(|a| matches!(a, crate::config::Action::Forward { ecs: Some(_), .. }))
            });

            // Warn if Forward actions use ECS but Pipeline-level ecs is not set
            // 当 Forward actions 使用 ECS 但 Pipeline 级 ecs 未设置时发出警告
            if pipeline_uses_ecs && p.ecs.is_none() {
                tracing::warn!(
                    pipeline = %p.id,
                    "Pipeline has Forward actions with 'ecs' but no pipeline-level 'ecs' config. \
                     Answers of from_client_ip actions are cached per subnet they send. \
                     Consider setting pipeline-level 'ecs' or splitting into separate pipelines. / \
                     Pipeline 的 Forward action 有 'ecs' 但 pipeline 级未配置 'ecs'。\
                     from_client_ip 动作的应答按它发送的子网分别缓存。建议设置 pipeline 级 'ecs' 或拆分为独立 pipeline。"
                );
            }

            reads.push(RuleReads::of(&rules, p.ecs.as_ref()));
            pipelines.push(RuntimePipeline {
                id: Arc::from(p.id),
                rules,
                uses_client_ip: pipeline_uses_client_ip,
                // Filled in below, once every pipeline is known / 所有 pipeline 都建好后在下面填入
                requester: RequesterScope::default(),
                rule_requester: RequesterScope::default(),
                ecs: p.ecs.clone(),
                uses_ecs: pipeline_uses_ecs,
                domain_exact_index, // 添加完全匹配索引 / Add exact match index
                domain_suffix_index,
                query_type_index, // 添加 query_type 索引 / Add query_type index
                always_check_rules,
            });
        }

        let mut pipeline_select = Vec::new();
        for s in cfg.pipeline_select {
            let mut matchers = Vec::new();
            let mut all_default = true;
            for m in s.matchers {
                if m.operator != MatchOperator::And {
                    all_default = false;
                }
                matchers.push(RuntimePipelineSelectorMatcherWithOp {
                    operator: m.operator,
                    matcher: RuntimePipelineSelectorMatcher::from_config(m.matcher)?,
                });
            }
            if all_default && !matchers.is_empty() && s.matcher_operator != MatchOperator::And {
                for m in &mut matchers {
                    m.operator = s.matcher_operator;
                }
            }
            pipeline_select.push(RuntimePipelineSelectRule {
                pipeline: s.pipeline,
                matchers,
                matcher_operator: s.matcher_operator,
            });
        }

        // 预处理所有 Forward action 的 upstream 字段（性能优化）/ Pre-process all Forward upstreams (performance optimization)
        for pipeline in &mut pipelines {
            for rule in &mut pipeline.rules {
                for action in &mut rule.actions {
                    action.pre_split_upstreams();
                }
                for action in &mut rule.response_actions_on_match {
                    action.pre_split_upstreams();
                }
                for action in &mut rule.response_actions_on_miss {
                    action.pre_split_upstreams();
                }
            }
        }

        // ✅ 新增：处理后台刷新专用规则
        // ✅ New: Process background refresh dedicated rule
        // Note: Currently unused, reserved for future implementation
        let _background_refresh_rule = match cfg.background_refresh_rule {
            Some(rule) => {
                // 转换配置的规则为运行时规则
                // Convert configured rule to runtime rule
                let mut matchers = Vec::new();
                for m in rule.matchers {
                    matchers.push(RuntimeMatcherWithOp {
                        operator: m.operator,
                        matcher: RuntimeMatcher::from_config(m.matcher)?,
                    });
                }

                let mut response_matchers = Vec::new();
                for rm in rule.response_matchers {
                    response_matchers.push(RuntimeResponseMatcherWithOp {
                        operator: rm.operator,
                        matcher: RuntimeResponseMatcher::from_config(rm.matcher)?,
                    });
                }

                Some(RuntimeRule {
                    name: Arc::from(rule.name),
                    matcher_operator: rule.matcher_operator,
                    matchers,
                    actions: rule.actions,
                    response_matchers,
                    response_matcher_operator: rule.response_matcher_operator,
                    response_actions_on_match: rule.response_actions_on_match,
                    response_actions_on_miss: rule.response_actions_on_miss,
                    merged_forward: rule.merged_forward,
                })
            }
            None => None, // 未配置，将在 Engine::new 中使用默认规则
        };

        // Build O(1) pipeline id lookup index / 构建 O(1) pipeline id 查找索引
        let pipeline_id_index: FxHashMap<Arc<str>, usize> = pipelines
            .iter()
            .enumerate()
            .map(|(i, p)| (p.id.clone(), i))
            .collect();

        for ((pipeline, scope), rule_reads) in pipelines
            .iter_mut()
            .zip(requester_scopes(&reads, &pipeline_id_index))
            .zip(&reads)
        {
            pipeline.requester = scope;
            pipeline.rule_requester = rule_reads.request_matchers.clone();
        }

        Ok(Self {
            settings: cfg.settings,
            pipeline_select,
            pipelines,
            pipeline_id_index,
            // background_refresh_rule,  // ✅ 暂时注释，等待 RuntimePipelineConfig 结构更新
        })
    }

    pub fn min_ttl(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.settings.min_ttl as u64)
    }

    /// The requester's part of the keys for `pipeline` (none for an unknown pipeline).
    /// `pipeline` 的键里属于请求方的部分（pipeline 不存在时为空）。
    pub fn requester_key(
        &self,
        pipeline: &str,
        requester: Requester,
        geoip_manager: Option<&Arc<crate::lock::RwLock<geoip::GeoIpManager>>>,
    ) -> RequesterKey {
        self.pipeline_id_index
            .get(pipeline)
            .map_or(RequesterKey::NONE, |&idx| {
                self.pipelines[idx].requester.key(requester, geoip_manager)
            })
    }

    pub fn upstream_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.settings.upstream_timeout_ms)
    }

    /// Collect all unique TCP upstreams from the configuration for warmup.
    /// 收集配置中所有唯一的 TCP upstream 用于预热。
    ///
    /// Returns a HashSet of upstream addresses that use TCP transport.
    /// 返回使用 TCP transport 的 upstream 地址的 HashSet。
    pub fn collect_tcp_upstreams(&self) -> FxHashSet<String> {
        use crate::config::Transport;
        let mut upstreams = FxHashSet::default();

        for pipeline in &self.pipelines {
            for rule in &pipeline.rules {
                // Check request phase actions / 检查请求阶段 actions
                for action in &rule.actions {
                    if let crate::config::Action::Forward {
                        upstream,
                        transport,
                        ..
                    } = action
                    {
                        let transport = transport.unwrap_or(Transport::Udp);
                        if matches!(transport, Transport::Tcp | Transport::TcpUdp)
                            && let Some(u) = upstream
                        {
                            // Handle comma-separated upstreams / 处理逗号分隔的 upstreams
                            for addr in u.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                                upstreams.insert(normalize_upstream_addr(addr));
                            }
                        }
                    }
                }
                // Check response phase actions / 检查响应阶段 actions
                for action in &rule.response_actions_on_match {
                    if let crate::config::Action::Forward {
                        upstream,
                        transport,
                        ..
                    } = action
                    {
                        let transport = transport.unwrap_or(Transport::Udp);
                        if matches!(transport, Transport::Tcp | Transport::TcpUdp)
                            && let Some(u) = upstream
                        {
                            for addr in u.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                                upstreams.insert(normalize_upstream_addr(addr));
                            }
                        }
                    }
                }
                for action in &rule.response_actions_on_miss {
                    if let crate::config::Action::Forward {
                        upstream,
                        transport,
                        ..
                    } = action
                    {
                        let transport = transport.unwrap_or(Transport::Udp);
                        if matches!(transport, Transport::Tcp | Transport::TcpUdp)
                            && let Some(u) = upstream
                        {
                            for addr in u.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                                upstreams.insert(normalize_upstream_addr(addr));
                            }
                        }
                    }
                }
            }
        }

        upstreams
    }
}

/// Normalize upstream address by stripping any protocol prefix.
/// 去除 upstream 地址中的协议前缀。
///
/// This function removes protocols like "tcp://", "udp://", "tcp+udp://" etc.
/// because the underlying network functions (TcpStream::connect, UdpSocket::send_to)
/// only accept raw "host:port" format.
///
/// 此函数移除 "tcp://", "udp://", "tcp+udp://" 等协议前缀，
/// 因为底层网络函数 (TcpStream::connect, UdpSocket::send_to)
/// 只接受原始的 "host:port" 格式。
fn normalize_upstream_addr(addr: &str) -> String {
    if let Some(idx) = addr.find("://") {
        // Strip protocol prefix (e.g., "tcp://", "udp://", "tcp+udp://")
        // 去除协议前缀
        addr[idx + 3..].to_string()
    } else {
        addr.to_string()
    }
}

fn normalize_geoip_country_codes(country_codes: Vec<String>, matcher: &str) -> Vec<Arc<str>> {
    if country_codes.is_empty() {
        tracing::warn!(
            matcher,
            "GeoIP country matcher has no country codes and will never match"
        );
    }
    country_codes
        .into_iter()
        .map(|code| Arc::from(code.to_ascii_uppercase()))
        .collect()
}

impl RuntimeMatcher {
    fn from_config(m: config::Matcher) -> anyhow::Result<Self> {
        Ok(match m {
            config::Matcher::Any => RuntimeMatcher::Any,
            config::Matcher::DomainSuffix { value } => RuntimeMatcher::DomainSuffix {
                value: Arc::from(value.to_ascii_lowercase()),
            },
            config::Matcher::ClientIp { cidr } => RuntimeMatcher::ClientIp { net: cidr.parse()? },
            config::Matcher::DomainRegex { value } => RuntimeMatcher::DomainRegex {
                regex: RegexBuilder::new(&value)
                    .size_limit(1_000_000)
                    .dfa_size_limit(1_000_000)
                    .build()?,
            },
            config::Matcher::GeoipCountry { country_codes } => RuntimeMatcher::GeoipCountry {
                country_codes: normalize_geoip_country_codes(country_codes, "geoip_country"),
            },
            config::Matcher::GeoipPrivate { expect } => RuntimeMatcher::GeoipPrivate { expect },
            config::Matcher::Qclass { value } => RuntimeMatcher::Qclass {
                value: parse_dns_class(&value)?,
            },
            config::Matcher::EdnsPresent { expect } => RuntimeMatcher::EdnsPresent { expect },
            config::Matcher::GeoSite { value } => RuntimeMatcher::GeoSite {
                tag: Arc::from(value),
            },
            config::Matcher::GeoSiteNot { value } => RuntimeMatcher::GeoSiteNot {
                tag: Arc::from(value),
            },
            config::Matcher::Qtype { value } => RuntimeMatcher::Qtype {
                value: parse_dns_type(&value)?,
            },
        })
    }

    #[inline]
    pub fn matches(
        &self,
        qname: &str,
        qclass: DNSClass,
        client_ip: IpAddr,
        edns_present: bool,
    ) -> bool {
        self.matches_with_geoip(qname, qclass, client_ip, edns_present, None, None)
    }

    #[inline]
    pub fn matches_with_geoip(
        &self,
        qname: &str,
        qclass: DNSClass,
        client_ip: IpAddr,
        edns_present: bool,
        geoip_manager: Option<
            &std::sync::Arc<crate::lock::RwLock<crate::matcher::geoip::GeoIpManager>>,
        >,
        geosite_manager: Option<
            &std::sync::Arc<crate::lock::RwLock<crate::matcher::geosite::GeoSiteManager>>,
        >,
    ) -> bool {
        match self {
            RuntimeMatcher::Any => true,
            RuntimeMatcher::DomainExact { value } => {
                // 完全匹配，大小写不敏感 / Exact match, case insensitive
                qname.eq_ignore_ascii_case(value)
            }
            RuntimeMatcher::DomainSuffix { value } => domain_suffix_matches(qname, value),
            RuntimeMatcher::ClientIp { net } => net.contains(&client_ip),
            RuntimeMatcher::DomainRegex { regex } => regex.is_match(qname),
            RuntimeMatcher::GeoipCountry { country_codes } => {
                // 按需获取锁：只在GeoIP matcher时才获取 / On-demand lock: only acquire for GeoIP matcher
                geoip_manager.map(|mgr| mgr.read()).is_some_and(|guard| {
                    matcher_helpers::match_geoip_country(&guard, client_ip, country_codes)
                })
            }
            RuntimeMatcher::GeoipPrivate { expect } => {
                crate::matcher::geoip::is_private_ip(client_ip) == *expect
            }
            RuntimeMatcher::Qclass { value } => &qclass == value,
            RuntimeMatcher::EdnsPresent { expect } => *expect == edns_present,
            RuntimeMatcher::GeoSite { tag } => {
                // 按需获取锁：只在GeoSite matcher时才获取 / On-demand lock: only acquire for GeoSite matcher
                geosite_manager
                    .map(|mgr| mgr.read())
                    .is_some_and(|guard| matcher_helpers::match_geosite(&guard, qname, tag))
            }
            RuntimeMatcher::GeoSiteNot { tag } => {
                // 按需获取锁：只在GeoSite matcher时才获取
                if let Some(manager) = geosite_manager {
                    let guard = manager.read();
                    !matcher_helpers::match_geosite(&guard, qname, tag)
                } else {
                    true // 无GeoSite管理器时，GeoSiteNot返回true
                }
            }
            RuntimeMatcher::Qtype { .. } => false, // Qtype matching requires qtype parameter
        }
    }

    #[inline]
    pub fn matches_with_qtype(
        &self,
        qname: &str,
        qclass: DNSClass,
        client_ip: IpAddr,
        edns_present: bool,
        qtype: RecordType,
        geoip_manager: Option<
            &std::sync::Arc<crate::lock::RwLock<crate::matcher::geoip::GeoIpManager>>,
        >,
        geosite_manager: Option<
            &std::sync::Arc<crate::lock::RwLock<crate::matcher::geosite::GeoSiteManager>>,
        >,
    ) -> bool {
        match self {
            RuntimeMatcher::Any => true,
            RuntimeMatcher::DomainExact { value } => {
                // 完全匹配，大小写不敏感 / Exact match, case insensitive
                qname.eq_ignore_ascii_case(value)
            }
            RuntimeMatcher::DomainSuffix { value } => domain_suffix_matches(qname, value),
            RuntimeMatcher::ClientIp { net } => net.contains(&client_ip),
            RuntimeMatcher::DomainRegex { regex } => regex.is_match(qname),
            RuntimeMatcher::GeoipCountry { country_codes } => {
                // 按需获取锁：只在GeoIP matcher时才获取 / On-demand lock: only acquire for GeoIP matcher
                geoip_manager.map(|mgr| mgr.read()).is_some_and(|guard| {
                    matcher_helpers::match_geoip_country(&guard, client_ip, country_codes)
                })
            }
            RuntimeMatcher::GeoipPrivate { expect } => {
                crate::matcher::geoip::is_private_ip(client_ip) == *expect
            }
            RuntimeMatcher::Qclass { value } => &qclass == value,
            RuntimeMatcher::EdnsPresent { expect } => *expect == edns_present,
            RuntimeMatcher::GeoSite { tag } => {
                // 按需获取锁：只在GeoSite matcher时才获取 / On-demand lock: only acquire for GeoSite matcher
                geosite_manager
                    .map(|mgr| mgr.read())
                    .is_some_and(|guard| matcher_helpers::match_geosite(&guard, qname, tag))
            }
            RuntimeMatcher::GeoSiteNot { tag } => {
                // 按需获取锁：只在GeoSite matcher时才获取
                if let Some(manager) = geosite_manager {
                    let guard = manager.read();
                    !matcher_helpers::match_geosite(&guard, qname, tag)
                } else {
                    true // 无GeoSite管理器时，GeoSiteNot返回true
                }
            }
            RuntimeMatcher::Qtype { value } => *value == qtype,
        }
    }
}

/// Immutable DNS request fields used by pipeline selector matchers.
pub struct PipelineSelectorQuery<'a> {
    pub listener_label: &'a str,
    pub client_ip: IpAddr,
    pub qname: &'a str,
    pub qclass: DNSClass,
    pub edns_present: bool,
    pub qtype: RecordType,
}

impl RuntimePipelineSelectorMatcher {
    fn from_config(m: config::PipelineSelectorMatcher) -> anyhow::Result<Self> {
        Ok(match m {
            config::PipelineSelectorMatcher::ListenerLabel { value } => {
                RuntimePipelineSelectorMatcher::ListenerLabel {
                    value: Arc::from(value),
                }
            }
            config::PipelineSelectorMatcher::ClientIp { cidr } => {
                RuntimePipelineSelectorMatcher::ClientIp { net: cidr.parse()? }
            }
            config::PipelineSelectorMatcher::DomainSuffix { value } => {
                RuntimePipelineSelectorMatcher::DomainSuffix {
                    value: Arc::from(value.to_ascii_lowercase()),
                }
            }
            config::PipelineSelectorMatcher::DomainRegex { value } => {
                RuntimePipelineSelectorMatcher::DomainRegex {
                    regex: RegexBuilder::new(&value)
                        .size_limit(1_000_000)
                        .dfa_size_limit(1_000_000)
                        .build()?,
                }
            }
            config::PipelineSelectorMatcher::Any => RuntimePipelineSelectorMatcher::Any,
            config::PipelineSelectorMatcher::Qclass { value } => {
                RuntimePipelineSelectorMatcher::Qclass {
                    value: parse_dns_class(&value)?,
                }
            }
            config::PipelineSelectorMatcher::EdnsPresent { expect } => {
                RuntimePipelineSelectorMatcher::EdnsPresent { expect }
            }
            config::PipelineSelectorMatcher::GeoSite { value } => {
                RuntimePipelineSelectorMatcher::GeoSite {
                    tag: Arc::from(value),
                }
            }
            config::PipelineSelectorMatcher::GeoSiteNot { value } => {
                RuntimePipelineSelectorMatcher::GeoSiteNot {
                    tag: Arc::from(value),
                }
            }
            config::PipelineSelectorMatcher::GeoipCountry { country_codes } => {
                RuntimePipelineSelectorMatcher::GeoipCountry {
                    country_codes: normalize_geoip_country_codes(country_codes, "geoip_country"),
                }
            }
            config::PipelineSelectorMatcher::GeoipPrivate { expect } => {
                RuntimePipelineSelectorMatcher::GeoipPrivate { expect }
            }
            config::PipelineSelectorMatcher::Qtype { value } => {
                RuntimePipelineSelectorMatcher::Qtype {
                    value: parse_dns_type(&value)?,
                }
            }
        })
    }

    #[inline]
    pub fn matches(
        &self,
        listener_label: &str,
        client_ip: IpAddr,
        qname: &str,
        qclass: DNSClass,
        edns_present: bool,
        geoip_manager: Option<
            &std::sync::Arc<crate::lock::RwLock<crate::matcher::geoip::GeoIpManager>>,
        >,
        geosite_manager: Option<
            &std::sync::Arc<crate::lock::RwLock<crate::matcher::geosite::GeoSiteManager>>,
        >,
    ) -> bool {
        let query = PipelineSelectorQuery {
            listener_label,
            client_ip,
            qname,
            qclass,
            edns_present,
            qtype: hickory_proto::rr::RecordType::A,
        };
        self.matches_with_qtype(&query, geoip_manager, geosite_manager)
    }

    /// Returns true if this matcher requires the GeoSite manager to evaluate.
    /// Used to skip unnecessary RwLock acquisition in the hot path.
    ///
    /// 如果此匹配器需要 GeoSite 管理器才能评估则返回 true。
    /// 用于在热路径中跳过不必要的 RwLock 获取。
    #[inline]
    pub const fn needs_geosite(&self) -> bool {
        matches!(
            self,
            RuntimePipelineSelectorMatcher::GeoSite { .. }
                | RuntimePipelineSelectorMatcher::GeoSiteNot { .. }
        )
    }

    /// Returns true if this matcher requires the GeoIP manager to evaluate.
    ///
    /// 如果此匹配器需要 GeoIP 管理器才能评估则返回 true。
    #[inline]
    pub const fn needs_geoip(&self) -> bool {
        matches!(self, RuntimePipelineSelectorMatcher::GeoipCountry { .. })
    }

    #[inline]
    pub fn matches_with_ready_managers(
        &self,
        query: &PipelineSelectorQuery<'_>,
        geoip_ready: Option<&crate::matcher::geoip::GeoIpManager>,
        geosite_ready: Option<&crate::matcher::geosite::GeoSiteManager>,
    ) -> bool {
        let PipelineSelectorQuery {
            listener_label,
            client_ip,
            qname,
            qclass,
            edns_present,
            qtype,
        } = *query;

        match self {
            RuntimePipelineSelectorMatcher::ListenerLabel { value } => {
                value.eq_ignore_ascii_case(listener_label)
            }
            RuntimePipelineSelectorMatcher::ClientIp { net } => net.contains(&client_ip),
            RuntimePipelineSelectorMatcher::DomainSuffix { value } => {
                domain_suffix_matches(qname, value)
            }
            RuntimePipelineSelectorMatcher::DomainRegex { regex } => regex.is_match(qname),
            RuntimePipelineSelectorMatcher::Any => true,
            RuntimePipelineSelectorMatcher::Qclass { value } => value == &qclass,
            RuntimePipelineSelectorMatcher::EdnsPresent { expect } => *expect == edns_present,
            RuntimePipelineSelectorMatcher::GeoSite { tag } => {
                geosite_ready.is_some_and(|mgr| mgr.matches(tag, qname))
            }
            RuntimePipelineSelectorMatcher::GeoSiteNot { tag } => {
                if let Some(mgr) = geosite_ready {
                    !mgr.matches(tag, qname)
                } else {
                    false
                }
            }
            RuntimePipelineSelectorMatcher::GeoipCountry { country_codes } => {
                geoip_ready.is_some_and(|mgr| mgr.matches_any_tag(client_ip, country_codes))
            }
            RuntimePipelineSelectorMatcher::GeoipPrivate { expect } => {
                crate::matcher::geoip::is_private_ip(client_ip) == *expect
            }
            RuntimePipelineSelectorMatcher::Qtype { value } => *value == qtype,
        }
    }

    #[inline]
    pub fn matches_with_qtype(
        &self,
        query: &PipelineSelectorQuery<'_>,
        geoip_manager: Option<
            &std::sync::Arc<crate::lock::RwLock<crate::matcher::geoip::GeoIpManager>>,
        >,
        geosite_manager: Option<
            &std::sync::Arc<crate::lock::RwLock<crate::matcher::geosite::GeoSiteManager>>,
        >,
    ) -> bool {
        let PipelineSelectorQuery {
            listener_label,
            client_ip,
            qname,
            qclass,
            edns_present,
            qtype,
        } = *query;

        match self {
            RuntimePipelineSelectorMatcher::ListenerLabel { value } => {
                value.eq_ignore_ascii_case(listener_label)
            }
            RuntimePipelineSelectorMatcher::ClientIp { net } => net.contains(&client_ip),
            RuntimePipelineSelectorMatcher::DomainSuffix { value } => {
                domain_suffix_matches(qname, value)
            }
            RuntimePipelineSelectorMatcher::DomainRegex { regex } => regex.is_match(qname),
            RuntimePipelineSelectorMatcher::Any => true,
            RuntimePipelineSelectorMatcher::Qclass { value } => value == &qclass,
            RuntimePipelineSelectorMatcher::EdnsPresent { expect } => *expect == edns_present,
            RuntimePipelineSelectorMatcher::GeoSite { tag } => {
                // 按需获取锁：只在GeoSite matcher时才获取 / On-demand lock: only acquire for GeoSite matcher
                geosite_manager
                    .map(|mgr| mgr.read())
                    .is_some_and(|guard| guard.matches(tag, qname))
            }
            RuntimePipelineSelectorMatcher::GeoSiteNot { tag } => {
                // 按需获取锁：只在GeoSite matcher时才获取
                if let Some(manager) = geosite_manager {
                    let guard = manager.read();
                    !guard.matches(tag, qname)
                } else {
                    false
                }
            }
            RuntimePipelineSelectorMatcher::GeoipCountry { country_codes } => {
                // 按需获取锁：只在GeoIP matcher时才获取 / On-demand lock: only acquire for GeoIP matcher
                geoip_manager
                    .map(|mgr| mgr.read())
                    .is_some_and(|guard| guard.matches_any_tag(client_ip, country_codes))
            }
            RuntimePipelineSelectorMatcher::GeoipPrivate { expect } => {
                crate::matcher::geoip::is_private_ip(client_ip) == *expect
            }
            RuntimePipelineSelectorMatcher::Qtype { value } => *value == qtype,
        }
    }
}

#[allow(dead_code)]
#[inline]
pub fn apply_match_operator(op: &MatchOperator, mut results: impl Iterator<Item = bool>) -> bool {
    match op {
        MatchOperator::And => results.all(|b| b),
        MatchOperator::Or => results.any(|b| b),
        MatchOperator::AndNot => !results.any(|b| b),
        MatchOperator::OrNot => !results.all(|b| b),
        MatchOperator::Not => !results.any(|b| b),
    }
}

/// Evaluate a left-to-right chain where each item carries its own operator. / 评估从左到右的链，其中每个项目都带有自己的运算符
/// The first item's result seeds the accumulator; empty chains default to true. / 第一个项目的结果作为累加器的种子；空链默认为 true
#[inline]
pub fn eval_match_chain<T>(
    entries: &[T],
    mut op_of: impl FnMut(&T) -> MatchOperator,
    mut pred: impl FnMut(&T) -> bool,
) -> bool {
    let mut iter = entries.iter();
    let Some(first) = iter.next() else {
        return true;
    };
    let mut acc = pred(first);
    for item in iter {
        let op = op_of(item);
        match op {
            MatchOperator::And => {
                if !acc {
                    continue;
                }
                acc = acc && pred(item);
            }
            MatchOperator::Or => {
                if acc {
                    continue;
                }
                acc = acc || pred(item);
            }
            MatchOperator::AndNot => {
                if !acc {
                    continue;
                }
                acc = acc && !pred(item);
            }
            MatchOperator::OrNot => {
                if acc {
                    continue;
                }
                acc = acc || !pred(item);
            }
            MatchOperator::Not => {
                if !acc {
                    continue;
                }
                acc = acc && !pred(item);
            }
        };
    }
    acc
}

#[inline]
fn try_parse_upstream_ip(upstream: &str) -> Option<IpAddr> {
    upstream
        .parse::<SocketAddr>()
        .ok()
        .map(|sa| sa.ip())
        .or_else(|| upstream.parse::<IpAddr>().ok())
}

impl RuntimeResponseMatcher {
    pub fn from_config(m: config::ResponseMatcher) -> anyhow::Result<Self> {
        Ok(match m {
            config::ResponseMatcher::UpstreamEquals { value } => {
                RuntimeResponseMatcher::UpstreamEquals {
                    value: Arc::from(value),
                }
            }
            config::ResponseMatcher::RequestDomainSuffix { value } => {
                RuntimeResponseMatcher::RequestDomainSuffix {
                    value: Arc::from(value.to_ascii_lowercase()),
                }
            }
            config::ResponseMatcher::RequestDomainRegex { value } => {
                RuntimeResponseMatcher::RequestDomainRegex {
                    regex: RegexBuilder::new(&value)
                        .size_limit(1_000_000)
                        .dfa_size_limit(1_000_000)
                        .build()?,
                }
            }
            config::ResponseMatcher::ResponseUpstreamIp { cidr } => {
                let mut nets = Vec::new();
                for part in cidr.split(',') {
                    let s = part.trim();
                    if s.is_empty() {
                        continue;
                    }
                    nets.push(s.parse()?);
                }
                RuntimeResponseMatcher::ResponseUpstreamIp { nets }
            }
            config::ResponseMatcher::ResponseAnswerIp { cidr } => {
                let mut nets = Vec::new();
                for part in cidr.split(',') {
                    let s = part.trim();
                    if s.is_empty() {
                        continue;
                    }
                    nets.push(s.parse()?);
                }
                RuntimeResponseMatcher::ResponseAnswerIp { nets }
            }
            config::ResponseMatcher::ResponseType { value } => {
                RuntimeResponseMatcher::ResponseType {
                    value: parse_dns_type(&value)?,
                }
            }
            config::ResponseMatcher::ResponseRcode { value } => {
                let upper = value.to_ascii_uppercase();
                let rc = match upper.as_str() {
                    "NOERROR" => Some(ResponseCode::NoError),
                    "FORMERR" => Some(ResponseCode::FormErr),
                    "SERVFAIL" => Some(ResponseCode::ServFail),
                    "NXDOMAIN" => Some(ResponseCode::NXDomain),
                    "NOTIMP" => Some(ResponseCode::NotImp),
                    "REFUSED" => Some(ResponseCode::Refused),
                    _ => None, // "OTHER" 或未知码 — 回退为 catch-all / "OTHER" or unknown — fallback to catch-all
                };
                RuntimeResponseMatcher::ResponseRcode { value: rc }
            }
            config::ResponseMatcher::ResponseQclass { value } => {
                RuntimeResponseMatcher::ResponseQclass {
                    value: parse_dns_class(&value)?,
                }
            }
            config::ResponseMatcher::ResponseEdnsPresent { expect } => {
                RuntimeResponseMatcher::ResponseEdnsPresent { expect }
            }
            config::ResponseMatcher::ResponseAnswerIpGeoipCountry { country_codes } => {
                RuntimeResponseMatcher::ResponseAnswerIpGeoipCountry {
                    country_codes: normalize_geoip_country_codes(
                        country_codes,
                        "response_answer_ip_geoip_country",
                    ),
                }
            }
            config::ResponseMatcher::ResponseAnswerIpGeoipPrivate { expect } => {
                RuntimeResponseMatcher::ResponseAnswerIpGeoipPrivate { expect }
            }
            config::ResponseMatcher::ResponseRequestDomainGeoSite { value } => {
                RuntimeResponseMatcher::ResponseRequestDomainGeoSite {
                    value: Arc::from(value),
                }
            }
            config::ResponseMatcher::ResponseRequestDomainGeoSiteNot { value } => {
                RuntimeResponseMatcher::ResponseRequestDomainGeoSiteNot {
                    value: Arc::from(value),
                }
            }
            config::ResponseMatcher::ResponseTxtContent { mode, value } => {
                let mode = TxtMatchMode::from_str(&mode)?;
                let regex = match mode {
                    TxtMatchMode::Regex => {
                        // ReDoS保护: 限制正则表达式大小 / ReDoS protection: limit regex size
                        const MAX_REGEX_LEN: usize = 1000;
                        if value.len() > MAX_REGEX_LEN {
                            anyhow::bail!(
                                "regex pattern too long: {} bytes (max {})",
                                value.len(),
                                MAX_REGEX_LEN
                            );
                        }
                        // 使用regex crate的大小限制来防止复杂度攻击
                        // Use regex crate size limit to prevent complexity attacks
                        Some(
                            RegexBuilder::new(&value)
                                .size_limit(1000) // 限制正则引擎状态空间 / limit regex engine state space
                                .dfa_size_limit(1000) // 限制DFA状态数 / limit DFA states
                                .build()
                                .map_err(|e| anyhow::anyhow!("invalid regex: {}", e))?,
                        )
                    }
                    _ => None,
                };
                RuntimeResponseMatcher::ResponseTxtContent {
                    mode,
                    value: Arc::from(value),
                    regex,
                }
            }
        })
    }

    pub fn matches(
        &self,
        upstream: &str,
        qname: &str,
        qtype: RecordType,
        qclass: DNSClass,
        msg: &Message,
        geoip_manager: Option<&crate::matcher::geoip::GeoIpManager>,
        geosite_manager: Option<&crate::matcher::geosite::GeoSiteManager>,
    ) -> bool {
        match self {
            RuntimeResponseMatcher::UpstreamEquals { value } => upstream == value.as_ref(),
            RuntimeResponseMatcher::RequestDomainSuffix { value } => {
                domain_suffix_matches(qname, value)
            }
            RuntimeResponseMatcher::RequestDomainRegex { regex } => regex.is_match(qname),
            RuntimeResponseMatcher::ResponseUpstreamIp { nets } => try_parse_upstream_ip(upstream)
                .map(|ip| nets.iter().any(|net| net.contains(&ip)))
                .unwrap_or(false),
            RuntimeResponseMatcher::ResponseAnswerIp { nets } => {
                // 使用辅助函数检查是否有任意 IP 匹配 CIDR / Use helper to check if any IP matches CIDR
                matcher_helpers::any_ip_matches_nets(msg, nets)
            }
            RuntimeResponseMatcher::ResponseType { value } => {
                let rrty = msg
                    .answers
                    .first()
                    .map(|r| r.record_type())
                    .unwrap_or(qtype);
                rrty == *value
            }
            RuntimeResponseMatcher::ResponseRcode { value } => {
                match value {
                    Some(rc) => msg.metadata.response_code == *rc,
                    None => {
                        // "OTHER" fallback: match any response code that is NOT one of the 6 standard codes
                        // "OTHER" 回退：匹配不在6个标准码中的任何响应码
                        !matches!(
                            msg.metadata.response_code,
                            ResponseCode::NoError
                                | ResponseCode::FormErr
                                | ResponseCode::ServFail
                                | ResponseCode::NXDomain
                                | ResponseCode::NotImp
                                | ResponseCode::Refused
                        )
                    }
                }
            }
            RuntimeResponseMatcher::ResponseQclass { value } => value == &qclass,
            RuntimeResponseMatcher::ResponseEdnsPresent { expect } => {
                let edns = msg.edns.is_some();
                edns == *expect
            }
            RuntimeResponseMatcher::ResponseAnswerIpGeoipCountry { country_codes } => {
                let Some(manager) = geoip_manager else {
                    return false;
                };
                let mut has_ip = false;
                let mut matches_country =
                    |ip| matcher_helpers::match_geoip_country(manager, ip, country_codes);
                let all_match = msg.answers.iter().all(|record| {
                    matcher_helpers::all_rdata_ips_match(
                        &record.data,
                        &mut has_ip,
                        &mut matches_country,
                    )
                });
                all_match && has_ip
            }
            RuntimeResponseMatcher::ResponseAnswerIpGeoipPrivate { expect } => {
                let mut is_private = crate::matcher::geoip::is_private_ip;
                let has_private_ip = msg.answers.iter().any(|record| {
                    matcher_helpers::rdata_has_matching_ip(&record.data, &mut is_private)
                }) || msg.additionals.iter().any(|record| {
                    matcher_helpers::rdata_has_matching_ip(&record.data, &mut is_private)
                });

                has_private_ip == *expect
            }
            RuntimeResponseMatcher::ResponseRequestDomainGeoSite { value } => {
                // 使用辅助函数检查请求域名是否属于指定的 GeoSite 分类 / Use helper to check if request domain belongs to GeoSite category
                geosite_manager.is_some_and(|mgr| matcher_helpers::match_geosite(mgr, qname, value))
            }
            RuntimeResponseMatcher::ResponseRequestDomainGeoSiteNot { value } => {
                // 使用辅助函数检查请求域名是否不属于指定的 GeoSite 分类 / Use helper to check if request domain does NOT belong to GeoSite category
                geosite_manager
                    .is_some_and(|mgr| !matcher_helpers::match_geosite(mgr, qname, value))
            }
            RuntimeResponseMatcher::ResponseTxtContent { mode, value, regex } => {
                // 从响应中提取 TXT 记录 / Extract TXT records from response
                use hickory_proto::rr::RData;
                let txt_data = msg
                    .answers
                    .iter()
                    .filter_map(|r| {
                        if let RData::TXT(txt) = &r.data {
                            Some(txt)
                        } else {
                            None
                        }
                    })
                    .flat_map(|txt| txt.txt_data.iter().flat_map(|s| s.as_ref()))
                    .copied()
                    .collect::<Vec<u8>>();

                let txt_str = String::from_utf8_lossy(&txt_data);

                match mode {
                    TxtMatchMode::Exact => txt_str == value.as_ref(),
                    TxtMatchMode::Prefix => txt_str.starts_with(value.as_ref()),
                    TxtMatchMode::Regex => {
                        if let Some(re) = regex {
                            re.is_match(&txt_str)
                        } else {
                            false
                        }
                    }
                }
            }
        }
    }
}

fn parse_dns_class(v: &str) -> anyhow::Result<DNSClass> {
    let upper = v.to_ascii_uppercase();
    let parsed = match upper.as_str() {
        "IN" => DNSClass::IN,
        "CH" | "CHAOS" => DNSClass::CH,
        "HS" => DNSClass::HS,
        _ => anyhow::bail!("unsupported qclass: {upper}"),
    };
    Ok(parsed)
}

fn parse_dns_type(v: &str) -> anyhow::Result<RecordType> {
    let upper = v.to_ascii_uppercase();
    let parsed = match upper.as_str() {
        "A" => RecordType::A,
        "AAAA" => RecordType::AAAA,
        "CNAME" => RecordType::CNAME,
        "MX" => RecordType::MX,
        "TXT" => RecordType::TXT,
        "NS" => RecordType::NS,
        "PTR" => RecordType::PTR,
        "HTTPS" => RecordType::HTTPS,
        "SOA" => RecordType::SOA,
        "SRV" => RecordType::SRV,
        "OPT" => RecordType::OPT,
        _ => anyhow::bail!("unsupported qtype: {upper}"),
    };
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::{MessageType, OpCode},
        rr::{
            Name, RData, Record,
            rdata::{
                A, AAAA, HTTPS, SVCB,
                svcb::{IpHint, SvcParamKey, SvcParamValue},
            },
        },
    };
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn settings_config(overrides: serde_json::Value) -> crate::config::PipelineConfig {
        serde_json::from_value(serde_json::json!({ "settings": overrides }))
            .expect("parse settings")
    }

    /// 初始值落在 [min, max] 之外时，流控从一开始就停在自己调不回去的位置，
    /// 所以三者一起校验；只看 min <= max 会漏掉初始值。
    /// An initial value outside [min, max] parks flow control where it can never
    /// return from, so all three are checked together; min <= max alone would
    /// miss the initial value.
    #[test]
    fn flow_control_permits_outside_their_range_are_rejected() {
        let above = settings_config(serde_json::json!({
            "flow_control_enabled": true,
            "flow_control_min_permits": 100,
            "flow_control_initial_permits": 900,
            "flow_control_max_permits": 800
        }));
        let error = RuntimePipelineConfig::from_config(above)
            .expect_err("an initial value above the ceiling must be rejected");
        assert!(
            error.to_string().contains("flow_control_initial_permits"),
            "unexpected error: {error}"
        );

        let below = settings_config(serde_json::json!({
            "flow_control_enabled": true,
            "flow_control_min_permits": 600,
            "flow_control_initial_permits": 500,
            "flow_control_max_permits": 800
        }));
        RuntimePipelineConfig::from_config(below)
            .expect_err("an initial value below the floor must be rejected");

        let ordered = settings_config(serde_json::json!({
            "flow_control_enabled": true,
            "flow_control_min_permits": 100,
            "flow_control_initial_permits": 500,
            "flow_control_max_permits": 800
        }));
        RuntimePipelineConfig::from_config(ordered).expect("the documented defaults stay valid");

        // 流控关闭时这三个值不生效，不该因此拒绝配置
        // The three values do nothing while flow control is off, so a
        // configuration must not be rejected for them
        let disabled = settings_config(serde_json::json!({
            "flow_control_enabled": false,
            "flow_control_min_permits": 100,
            "flow_control_initial_permits": 900,
            "flow_control_max_permits": 800
        }));
        RuntimePipelineConfig::from_config(disabled)
            .expect("values that do nothing must not block startup");
    }

    /// upstream_timeout_ms = 0 让每次上游请求在发出的同一刻超时，配置能通过
    /// 但没有任何查询能被应答。
    /// upstream_timeout_ms = 0 expires every upstream request as it is issued:
    /// the configuration loads and then no query can ever be answered.
    #[test]
    fn a_zero_upstream_timeout_is_rejected() {
        let zero = settings_config(serde_json::json!({ "upstream_timeout_ms": 0 }));
        let error = RuntimePipelineConfig::from_config(zero)
            .expect_err("upstream_timeout_ms = 0 must be rejected");
        assert!(
            error.to_string().contains("upstream_timeout_ms"),
            "unexpected error: {error}"
        );

        let one = settings_config(serde_json::json!({ "upstream_timeout_ms": 1 }));
        RuntimePipelineConfig::from_config(one).expect("a one millisecond timeout stays valid");
    }

    /// 这两个值此前没有校验：cache_max_ttl = 0 静默关掉缓存，
    /// threshold_percent > 100 让每次缓存命中都触发后台刷新。
    /// Neither value was validated: cache_max_ttl = 0 silently disabled the
    /// cache and a threshold above 100 made every cache hit refresh upstream.
    #[test]
    fn cache_settings_outside_their_range_are_rejected() {
        let zero_ttl = settings_config(serde_json::json!({ "cache_max_ttl": 0 }));
        let error = RuntimePipelineConfig::from_config(zero_ttl)
            .expect_err("cache_max_ttl = 0 must be rejected");
        assert!(
            error.to_string().contains("cache_max_ttl"),
            "unexpected error: {error}"
        );

        let over_100 = settings_config(serde_json::json!({
            "cache_refresh_threshold_percent": 250
        }));
        let error = RuntimePipelineConfig::from_config(over_100)
            .expect_err("a refresh threshold above 100% must be rejected");
        assert!(
            error
                .to_string()
                .contains("cache_refresh_threshold_percent"),
            "unexpected error: {error}"
        );

        let at_100 = settings_config(serde_json::json!({
            "cache_refresh_threshold_percent": 100
        }));
        RuntimePipelineConfig::from_config(at_100)
            .expect_err("100% refreshes on every hit, same as above 100");

        // 边界值仍然合法 / The boundary values stay valid
        RuntimePipelineConfig::from_config(settings_config(serde_json::json!({
            "cache_max_ttl": 1,
            "cache_refresh_threshold_percent": 99
        })))
        .expect("boundary values must stay valid");
    }

    #[test]
    fn overlapping_geoip_tag_reaches_all_runtime_matchers() {
        let json = r#"{
            "entries": [
                { "country_code": "US", "ips": ["104.16.0.0/12"] },
                { "country_code": "cloudflare", "ips": ["104.16.0.0/12", "2606:4700::/32"] }
            ]
        }"#;
        let path = std::env::temp_dir().join("geoip_runtime_matchers.json");
        std::fs::write(&path, json).unwrap();

        let mut manager = geoip::GeoIpManager::new(None).unwrap();
        manager.load_from_v2ray_file(&path).unwrap();
        let manager = Arc::new(crate::lock::RwLock::new(manager));
        let ip: IpAddr = "104.16.0.1".parse().unwrap();
        let tags = vec![Arc::from("cloudflare")];

        let request = RuntimeMatcher::GeoipCountry {
            country_codes: tags.clone(),
        };
        assert!(request.matches_with_qtype(
            "example.com",
            DNSClass::IN,
            ip,
            false,
            RecordType::A,
            Some(&manager),
            None,
        ));

        let pipeline = RuntimePipelineSelectorMatcher::GeoipCountry {
            country_codes: tags.clone(),
        };
        let query = PipelineSelectorQuery {
            listener_label: "test",
            client_ip: ip,
            qname: "example.com",
            qclass: DNSClass::IN,
            edns_present: false,
            qtype: RecordType::A,
        };
        let guard = manager.read();
        assert!(pipeline.matches_with_ready_managers(&query, Some(&guard), None));

        let response = RuntimeResponseMatcher::ResponseAnswerIpGeoipCountry {
            country_codes: tags,
        };
        let mut message = Message::new(0, MessageType::Response, OpCode::Query);
        message.add_answer(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            300,
            RData::A(A(Ipv4Addr::new(104, 16, 0, 1))),
        ));
        assert!(response.matches(
            "udp:test",
            "example.com",
            RecordType::A,
            DNSClass::IN,
            &message,
            Some(&guard),
            None,
        ));

        let mut https_message = Message::new(0, MessageType::Response, OpCode::Query);
        https_message.add_answer(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            300,
            RData::HTTPS(HTTPS(SVCB::new(
                1,
                Name::root(),
                vec![
                    (
                        SvcParamKey::Ipv4Hint,
                        SvcParamValue::Ipv4Hint(IpHint(vec![A(Ipv4Addr::new(104, 21, 11, 126))])),
                    ),
                    (
                        SvcParamKey::Ipv6Hint,
                        SvcParamValue::Ipv6Hint(IpHint(vec![AAAA(
                            "2606:4700:3034::6815:b7e".parse::<Ipv6Addr>().unwrap(),
                        )])),
                    ),
                ],
            ))),
        ));
        assert!(response.matches(
            "udp:test",
            "example.com",
            RecordType::HTTPS,
            DNSClass::IN,
            &https_message,
            Some(&guard),
            None,
        ));
        let country_response = RuntimeResponseMatcher::ResponseAnswerIpGeoipCountry {
            country_codes: vec![Arc::from("US")],
        };
        assert!(country_response.matches(
            "udp:test",
            "example.com",
            RecordType::HTTPS,
            DNSClass::IN,
            &https_message,
            Some(&guard),
            None,
        ));

        let no_hint_record = Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            300,
            RData::HTTPS(HTTPS(SVCB::new(1, Name::root(), vec![]))),
        );
        let mut no_hint_message = Message::new(0, MessageType::Response, OpCode::Query);
        no_hint_message.add_answer(no_hint_record.clone());
        assert!(!country_response.matches(
            "udp:test",
            "example.com",
            RecordType::HTTPS,
            DNSClass::IN,
            &no_hint_message,
            Some(&guard),
            None,
        ));
        let mut mixed_no_hint_message = https_message.clone();
        mixed_no_hint_message.add_answer(no_hint_record);
        assert!(country_response.matches(
            "udp:test",
            "example.com",
            RecordType::HTTPS,
            DNSClass::IN,
            &mixed_no_hint_message,
            Some(&guard),
            None,
        ));

        assert!(!response.matches(
            "udp:test",
            "example.com",
            RecordType::HTTPS,
            DNSClass::IN,
            &https_message,
            None,
            None,
        ));

        let cidr_response = RuntimeResponseMatcher::ResponseAnswerIp {
            nets: vec!["104.21.0.0/16".parse().unwrap()],
        };
        assert!(cidr_response.matches(
            "udp:test",
            "example.com",
            RecordType::HTTPS,
            DNSClass::IN,
            &https_message,
            Some(&guard),
            None,
        ));

        let mut svcb_answer_message = Message::new(0, MessageType::Response, OpCode::Query);
        svcb_answer_message.add_answer(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            300,
            RData::SVCB(SVCB::new(
                1,
                Name::root(),
                vec![
                    (
                        SvcParamKey::Ipv4Hint,
                        SvcParamValue::Ipv4Hint(IpHint(vec![A(Ipv4Addr::new(104, 21, 11, 126))])),
                    ),
                    (
                        SvcParamKey::Ipv6Hint,
                        SvcParamValue::Ipv6Hint(IpHint(vec![AAAA(
                            "2606:4700:3034::6815:b7e".parse::<Ipv6Addr>().unwrap(),
                        )])),
                    ),
                ],
            )),
        ));
        assert!(country_response.matches(
            "udp:test",
            "example.com",
            RecordType::SVCB,
            DNSClass::IN,
            &svcb_answer_message,
            Some(&guard),
            None,
        ));
        assert!(cidr_response.matches(
            "udp:test",
            "example.com",
            RecordType::SVCB,
            DNSClass::IN,
            &svcb_answer_message,
            Some(&guard),
            None,
        ));

        let mut mixed_message = https_message.clone();
        mixed_message.add_answer(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            300,
            RData::A(A(Ipv4Addr::new(203, 0, 113, 1))),
        ));
        assert!(!response.matches(
            "udp:test",
            "example.com",
            RecordType::HTTPS,
            DNSClass::IN,
            &mixed_message,
            Some(&guard),
            None,
        ));

        let mut additional_message = Message::new(0, MessageType::Response, OpCode::Query);
        additional_message.add_additional(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            300,
            RData::A(A(Ipv4Addr::new(104, 21, 11, 126))),
        ));
        assert!(!response.matches(
            "udp:test",
            "example.com",
            RecordType::A,
            DNSClass::IN,
            &additional_message,
            Some(&guard),
            None,
        ));
        assert!(cidr_response.matches(
            "udp:test",
            "example.com",
            RecordType::A,
            DNSClass::IN,
            &additional_message,
            Some(&guard),
            None,
        ));

        let mut svcb_message = Message::new(0, MessageType::Response, OpCode::Query);
        svcb_message.add_additional(Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            300,
            RData::SVCB(SVCB::new(
                1,
                Name::root(),
                vec![(
                    SvcParamKey::Ipv4Hint,
                    SvcParamValue::Ipv4Hint(IpHint(vec![A(Ipv4Addr::new(192, 168, 1, 1))])),
                )],
            )),
        ));
        let private_response =
            RuntimeResponseMatcher::ResponseAnswerIpGeoipPrivate { expect: true };
        assert!(private_response.matches(
            "udp:test",
            "example.com",
            RecordType::SVCB,
            DNSClass::IN,
            &svcb_message,
            Some(&guard),
            None,
        ));

        drop(guard);
        let _ = std::fs::remove_file(path);
    }

    /// 域名后缀按点分段：不带点的值命中它本身和子域名，带点的值只命中子域名，尾巴相同的别的域名都不算。
    /// Domain suffixes compare by label: a plain value matches itself and subdomains, a dotted one subdomains
    /// only, and another name that merely ends in the same letters matches neither.
    #[test]
    fn domain_suffix_matches_by_label() {
        let cases = [
            ("example.com", "example.com", true),
            ("www.example.com", "example.com", true),
            ("a.b.example.com", "example.com", true),
            ("notexample.com", "example.com", false),
            ("example.com.cn", "example.com", false),
            ("example.com", ".example.com", false),
            ("www.example.com", ".example.com", true),
            ("notexample.com", ".example.com", false),
            ("cn", "cn", true),
            ("example.cn", "cn", true),
            ("examplecn", "cn", false),
            ("anything.test", "", true),
        ];
        for (qname, suffix, expected) in cases {
            assert_eq!(
                domain_suffix_matches(qname, suffix),
                expected,
                "{qname} against {suffix:?}"
            );
        }
    }

    /// 两种写法进后缀索引时用同一个键：查找是按点从整名往上走的，带开头的点就永远查不到。
    /// Both spellings enter the suffix index under one key: lookups walk up the name by label, so a key with
    /// a leading dot would never be found.
    #[test]
    fn domain_suffix_index_keys_drop_the_leading_dot() {
        assert_eq!(domain_suffix_index_key(".example.com"), "example.com");
        assert_eq!(domain_suffix_index_key("example.com"), "example.com");
        let cfg: PipelineConfig = serde_json::from_value(serde_json::json!({
            "pipelines": [{
                "id": "main",
                "rules": [
                    { "name": "dotted", "matchers": [{ "type": "domain_suffix", "value": ".dotted.test" }], "actions": [{ "type": "deny" }] },
                    { "name": "plain", "matchers": [{ "type": "domain_suffix", "value": "Plain.Test" }], "actions": [{ "type": "deny" }] }
                ]
            }]
        }))
        .expect("parse config");
        let runtime = RuntimePipelineConfig::from_config(cfg).expect("runtime config");
        let index = &runtime.pipelines[0].domain_suffix_index;
        assert_eq!(index.get("dotted.test").map(Vec::as_slice), Some(&[0][..]));
        assert_eq!(index.get("plain.test").map(Vec::as_slice), Some(&[1][..]));
        assert!(!index.contains_key(".dotted.test"));
    }

    /// 响应阶段的 request_domain_suffix 和请求阶段同一个比较。
    /// The response-phase request_domain_suffix uses the same comparison as the request phase.
    #[test]
    fn response_request_domain_suffix_matches_by_label() {
        let message = Message::new(0, MessageType::Response, OpCode::Query);
        let check = |value: &str, qname: &str| {
            RuntimeResponseMatcher::RequestDomainSuffix {
                value: Arc::from(value),
            }
            .matches(
                "udp:test",
                qname,
                RecordType::A,
                DNSClass::IN,
                &message,
                None,
                None,
            )
        };
        assert!(check("svc.test", "svc.test"));
        assert!(check("svc.test", "a.svc.test"));
        assert!(!check("svc.test", "notsvc.test"));
        assert!(!check(".svc.test", "svc.test"));
        assert!(check(".svc.test", "a.svc.test"));
    }
}
