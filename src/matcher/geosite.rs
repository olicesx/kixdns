// GeoSite 域名分类匹配器 / GeoSite domain category matcher
// 支持基于域名分类的路由决策 / Supports routing decisions based on domain categorization

use std::fs;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use anyhow::Context;
use moka::sync::Cache as MokaCache;
use notify::{Config, RecommendedWatcher, RecursiveMode, Watcher};
use regex::{Regex, RegexBuilder};
use rustc_hash::{FxHashMap, FxHashSet, FxHasher};
use serde::Deserialize;
use tracing::{debug, info, warn};

use super::domain_suffix_matches;
use crate::lock::RwLock;

/// 域名匹配器类型 / Domain matcher type
#[derive(Debug, Clone)]
pub enum DomainMatcher {
    /// 完全匹配 / Full domain match
    Full(String),
    /// 后缀匹配：域名本身及其所有子域名，按整段比较；开头的点不计
    /// Suffix match: the domain itself and every subdomain, by whole labels; a leading dot is ignored
    Suffix(String),
    /// 关键词匹配 / Keyword match
    Keyword(String),
    /// 正则匹配 / Regex match
    Regex(Regex),
}

impl DomainMatcher {
    /// 检查域名是否匹配 / Check if domain matches
    pub fn matches(&self, domain: &str) -> bool {
        match self {
            DomainMatcher::Full(pattern) => domain.eq_ignore_ascii_case(pattern),
            DomainMatcher::Suffix(suffix) => {
                // 开头的点不计：.github.com 和 github.com 一样匹配 github.com 及其子域名。按整段比较，
                // 所以 github.com 不匹配 notgithub.com。
                // A leading dot is ignored: .github.com, like github.com, matches github.com and its
                // subdomains. Labels compare whole, so github.com does not match notgithub.com.
                let suffix = suffix.strip_prefix('.').unwrap_or(suffix);
                if suffix.is_empty() {
                    // 空值匹配不到任何域名，而不是全部 / An empty value matches no domain, not every one
                    return false;
                }
                if domain
                    .bytes()
                    .chain(suffix.bytes())
                    .any(|b| b.is_ascii_uppercase())
                {
                    domain_suffix_matches(
                        &domain.to_ascii_lowercase(),
                        &suffix.to_ascii_lowercase(),
                    )
                } else {
                    domain_suffix_matches(domain, suffix)
                }
            }
            DomainMatcher::Keyword(keyword) => {
                // 智能检查：先看是否需要转换 / Smart check: see if conversion is needed
                if domain.bytes().all(|b| !b.is_ascii_uppercase()) {
                    // domain 已经是小写，零分配比较 / domain already lowercase, zero-allocation
                    domain.contains(keyword)
                } else {
                    // 需要转换 / Need conversion
                    domain
                        .to_ascii_lowercase()
                        .contains(&keyword.to_ascii_lowercase())
                }
            }
            DomainMatcher::Regex(regex) => regex.is_match(domain),
        }
    }
}

/// GeoSite 条目 / GeoSite entry
#[derive(Debug, Clone)]
pub struct GeoSiteEntry {
    pub tag: String,
    pub matchers: Vec<DomainMatcher>,
}

impl GeoSiteEntry {
    /// 标准化：将所有匹配器转换为小写（配置加载时调用）
    /// Normalization: convert all matchers to lowercase (called during config loading)
    #[inline]
    pub fn normalized(mut self) -> Self {
        for matcher in &mut self.matchers {
            match matcher {
                DomainMatcher::Full(domain) => *domain = domain.to_ascii_lowercase(),
                DomainMatcher::Suffix(suffix) => *suffix = suffix.to_ascii_lowercase(),
                DomainMatcher::Keyword(keyword) => *keyword = keyword.to_ascii_lowercase(),
                DomainMatcher::Regex(_) => {} // 正则不转换 / Regex not converted
            }
        }
        self
    }
}

// Keep the original rule order for inspection. Build indexes on every tag replacement.
#[derive(Default)]
struct IndexedTag {
    rules: Vec<DomainMatcher>,
    exact: FxHashSet<String>,
    suffix: FxHashSet<String>,
    remaining: Vec<usize>,
}

impl From<Vec<DomainMatcher>> for IndexedTag {
    fn from(rules: Vec<DomainMatcher>) -> Self {
        let mut tag = Self {
            rules,
            ..Self::default()
        };
        for (i, rule) in tag.rules.iter().enumerate() {
            match rule {
                DomainMatcher::Full(name) => {
                    tag.exact.insert(name.to_ascii_lowercase());
                }
                DomainMatcher::Suffix(name) if !name.starts_with("..") => {
                    if !name.trim_start_matches('.').is_empty() {
                        tag.suffix
                            .insert(name.trim_start_matches('.').to_ascii_lowercase());
                    }
                }
                _ => tag.remaining.push(i),
            }
        }
        tag
    }
}

impl IndexedTag {
    fn matches(&self, domain: &str) -> bool {
        let lower = domain.to_ascii_lowercase();
        if self.exact.contains(&lower) {
            return true;
        }
        let mut part = lower.as_str();
        loop {
            if self.suffix.contains(part) {
                return true;
            }
            let Some((_, rest)) = part.split_once('.') else {
                break;
            };
            part = rest;
        }
        self.remaining
            .iter()
            .any(|&i| self.rules[i].matches(domain))
    }
}

/// GeoSite 数据库管理器 / GeoSite database manager
/// 使用 FxHashMap 实现高性能查找（由外层 RwLock 保护线程安全）/ Uses FxHashMap for high-performance lookup (thread-safety protected by outer RwLock)
pub struct GeoSiteManager {
    // Tag -> Domain matchers
    database: FxHashMap<String, IndexedTag>,
    // Query cache: hash(tag, domain) -> bool (零分配优化 / zero-allocation optimization)
    cache: MokaCache<u64, bool>,
    // 每个数据文件贡献的 tag，重载时据此只替换该文件的条目
    // Tags contributed by each data file, so a reload replaces only that file's entries
    sources: FxHashMap<PathBuf, Vec<String>>,
}

/// 一个数据文件解析出的 tag 与域名匹配器，尚未进入管理器
/// Tags and matchers parsed out of one data file, not yet applied to a manager
pub type ParsedGeoSite = Vec<(String, Vec<DomainMatcher>)>;

impl Default for GeoSiteManager {
    fn default() -> Self {
        Self::new()
    }
}

impl GeoSiteManager {
    /// 创建新的 GeoSite 管理器 / Create new GeoSite manager
    pub fn new() -> Self {
        // 初始时创建一个小缓存，加载数据后会根据实际条数重建
        Self {
            database: FxHashMap::default(),
            cache: MokaCache::builder().max_capacity(1000).build(),
            sources: FxHashMap::default(),
        }
    }

    /// 重建缓存（在加载数据后调用）/ Rebuild cache (call after loading data)
    fn rebuild_cache(&mut self) {
        // 根据实际加载的域名数量设置缓存大小
        // 统计所有标签的域名总数
        let total_domains: usize = self.database.values().map(|tag| tag.rules.len()).sum();

        // 缓存大小为域名总数的 2 倍，最小 10000，最大 1000000
        let cache_capacity = (total_domains * 2).clamp(10_000, 1_000_000) as u64;

        tracing::info!(
            geosite_tags = self.database.len(),
            total_domains = total_domains,
            cache_capacity = cache_capacity,
            "Rebuilding GeoSite cache"
        );

        self.cache = MokaCache::builder().max_capacity(cache_capacity).build();
    }

    /// 添加 GeoSite 条目 / Add GeoSite entry
    pub fn add_entry(&mut self, entry: GeoSiteEntry) {
        // 在添加时自动标准化 / Auto-normalize on add
        let normalized = entry.normalized();
        self.database
            .insert(normalized.tag, normalized.matchers.into());
    }

    /// 检查域名是否匹配指定的 GeoSite 标签 / Check if domain matches specified GeoSite tag
    ///
    /// # 参数 / Parameters
    /// - `tag`: GeoSite 标签（如 "cn", "google", "category-ads"）/ GeoSite tag
    /// - `domain`: 要检查的域名 / Domain to check
    ///
    /// # 返回 / Returns
    /// - `true`: 域名匹配该标签 / Domain matches the tag
    /// - `false`: 域名不匹配该标签 / Domain does not match the tag
    #[inline]
    pub fn matches(&self, tag: &str, domain: &str) -> bool {
        // 零分配优化：使用哈希值作为缓存键 / Zero-allocation optimization: use hash as cache key
        // 使用 FxHasher 计算组合哈希 / Use FxHasher to compute combined hash
        let mut hasher = FxHasher::default();
        tag.hash(&mut hasher);
        domain.hash(&mut hasher);
        let key = hasher.finish();

        // 检查缓存 / Check cache
        if let Some(result) = self.cache.get(&key) {
            return result;
        }

        let result = self.matches_impl(tag, domain);
        self.cache.insert(key, result);
        result
    }

    /// 检查域名是否匹配指定的 GeoSite 标签（内部实现）/ Internal implementation
    fn matches_impl(&self, tag: &str, domain: &str) -> bool {
        // 不区分大小写：将 tag 转换为小写再查找 / Case insensitive: convert tag to lowercase before lookup
        let tag_lower = tag.to_ascii_lowercase();

        self.database
            .get(&tag_lower)
            .is_some_and(|tag| tag.matches(domain))
    }

    /// 获取已加载的标签列表 / Get list of loaded tags
    #[inline]
    pub fn tags(&self) -> Vec<String> {
        self.database.keys().cloned().collect()
    }

    /// 检查标签是否已加载 / Check if tag is loaded
    #[inline]
    pub fn has_tag(&self, tag: &str) -> bool {
        self.database.contains_key(tag)
    }

    /// 获取标签的所有域名匹配器（仅用于调试）/ Get all domain matchers for a tag (debug only)
    #[inline]
    pub fn get_tag_matchers(&self, tag: &str) -> Option<Vec<DomainMatcher>> {
        self.database.get(tag).map(|entry| entry.rules.clone())
    }
}

/// V2Ray .dat 文件格式常量 / V2Ray .dat file format constants
mod dat_format {
    /// 文件头魔数 / File header magic number
    /// Note: Reserved for future dat file format parsing
    #[allow(dead_code)]
    pub const HEADER_MAGIC: &[u8; 4] = b"\x0D\x0A\x0D\x0A";

    /// 域名类型常量 / Domain type constants
    /// Note: Reserved for future use in dat file parsing
    #[allow(dead_code)]
    pub const TYPE_FULL: u8 = 0x01; // 完整匹配 / Full match
    #[allow(dead_code)]
    pub const TYPE_SUBDOMAIN: u8 = 0x02; // 子域名匹配 / Subdomain match
    #[allow(dead_code)]
    pub const TYPE_KEYWORD: u8 = 0x03; // 关键词匹配 / Keyword match
    #[allow(dead_code)]
    pub const TYPE_REGEX: u8 = 0x04; // 正则匹配 / Regex match
}

/// V2Ray GeoSite 数据格式 / V2Ray GeoSite data format
#[derive(Debug, Clone, Deserialize)]
pub struct V2RayGeoSite {
    /// Tag 名称 / Tag name
    pub tag: String,
    /// 域名列表 / Domain list
    pub domains: Vec<String>,
}

/// V2Ray GeoSite 列表格式 / V2Ray GeoSite list format
#[derive(Debug, Clone, Deserialize)]
pub struct V2RayGeoSiteList {
    /// GeoSite 条目列表 / GeoSite entries
    pub entries: Vec<V2RayGeoSite>,
}

/// .dat 文件索引条目 / .dat file index entry
/// Note: Reserved for future optimization of dat file parsing
#[allow(dead_code)]
#[derive(Debug, Clone)]
struct DatIndexEntry {
    /// Tag 名称 / Tag name
    tag: String,
    /// 在数据段中的偏移量 / Offset in data section
    offset: u32,
    /// 数据长度 / Data length
    length: u32,
}

/// Split a GeoSite tag with optional `@attr` filter into (base, Option<attr>)
/// `category-games@cn` → (`category-games`, Some(`cn`))
/// `category-games`    → (`category-games`, None)
fn split_tag_attr(tag: &str) -> (&str, Option<&str>) {
    match tag.split_once('@') {
        Some((base, attr)) if !base.is_empty() && !attr.is_empty() => (base, Some(attr)),
        _ => (tag, None),
    }
}

/// Check if a domain's attributes satisfy the `@attr` filter
/// `cn`   → domain must have attribute `cn`
/// `!cn`  → domain must NOT have attribute `cn`
///
/// Note: `!` negation is a kixdns extension. V2Ray matches `@!cn` as a literal
/// attribute key (not negation), so configs ported from V2Ray behave differently.
fn attr_filter_matches(attrs: &[String], filter: &str) -> bool {
    if let Some(neg) = filter.strip_prefix('!') {
        !attrs.iter().any(|a| a.eq_ignore_ascii_case(neg))
    } else {
        attrs.iter().any(|a| a.eq_ignore_ascii_case(filter))
    }
}

/// Parse a V2Ray Domain.Attribute protobuf message to extract the key field
/// Attribute { string key = 1; oneof typed_value { ... } }
fn parse_attribute_key(data: &[u8]) -> Option<String> {
    let mut pos = 0;
    while pos < data.len() {
        let field_tag = data[pos] >> 3;
        let wire_type = data[pos] & 0x07;
        pos += 1;

        match field_tag {
            1 => {
                let len = parse_varint(data, &mut pos).ok()?;
                if pos + len > data.len() {
                    return None;
                }
                return std::str::from_utf8(&data[pos..pos + len])
                    .ok()
                    .map(|s| s.to_ascii_lowercase());
            }
            _ => match wire_type {
                0 => {
                    parse_varint(data, &mut pos).ok()?;
                }
                1 => {
                    pos += 8;
                }
                5 => {
                    pos += 4;
                }
                2 => {
                    let len = parse_varint(data, &mut pos).ok()?;
                    pos += len;
                }
                _ => return None,
            },
        }
    }
    None
}

/// 解析 varint / Parse varint
fn parse_varint(data: &[u8], pos: &mut usize) -> anyhow::Result<usize> {
    let mut result = 0usize;
    let mut shift = 0;

    loop {
        if *pos >= data.len() {
            anyhow::bail!("unexpected end of file");
        }
        let byte = data[*pos];
        *pos += 1;
        result |= ((byte & 0x7F) as usize) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            break;
        }
    }

    Ok(result)
}

impl GeoSiteManager {
    /// 从 V2Ray 格式文件加载 GeoSite 数据 / Load GeoSite data from V2Ray format file
    ///
    /// # 参数 / Parameters
    /// - `path`: 文件路径 / File path
    ///
    /// # 返回 / Returns
    /// 返回加载的条目数量 / Returns the number of loaded entries
    ///
    /// # 错误 / Errors
    /// 如果文件不存在或格式错误，返回错误 / Returns error if file doesn't exist or format is invalid
    ///
    /// # 示例 / Example
    /// ```no_run
    /// use kixdns::matcher::geosite::GeoSiteManager;
    /// let mut manager = GeoSiteManager::new();
    /// let count = manager.load_from_v2ray_file("geosite.json").unwrap();
    /// println!("Loaded {} GeoSite entries", count);
    /// ```
    pub fn load_from_v2ray_file<P: AsRef<Path>>(&mut self, path: P) -> anyhow::Result<usize> {
        let path = path.as_ref();
        let parsed = Self::parse_file(path, &[])?;
        Ok(self.apply_source(path, parsed))
    }

    /// 从 .dat 文件按需加载指定的 GeoSite tags / Load specified GeoSite tags from .dat file on-demand
    ///
    /// # 参数 / Parameters
    /// - `path`: .dat 文件路径 / .dat file path
    /// - `tags`: 需要加载的 tag 列表 / List of tags to load
    ///
    /// # 返回 / Returns
    /// 返回实际加载的条目数量 / Returns the number of entries actually loaded
    ///
    /// # 错误 / Errors
    /// 如果文件不存在或格式错误，返回错误 / Returns error if file doesn't exist or format is invalid
    pub fn load_from_dat_file<P: AsRef<Path>>(&mut self, path: P) -> anyhow::Result<usize> {
        let path = path.as_ref();
        let parsed = Self::parse_dat_file(path)?;
        Ok(self.apply_source(path, parsed))
    }

    /// 解析 .dat 文件，不触碰管理器状态 / Parse a .dat file without touching manager state
    ///
    /// 与 [`Self::apply_source`] 配合使用：调用方可以在锁外解析，只在替换数据时
    /// 短暂持有写锁；解析失败时管理器保持原样。
    /// Pairs with [`Self::apply_source`]: callers parse outside the lock and hold
    /// the write lock only while swapping data in, and a failed parse leaves the
    /// manager untouched.
    pub fn parse_dat_file<P: AsRef<Path>>(path: P) -> anyhow::Result<ParsedGeoSite> {
        let path = path.as_ref();

        // 读取文件内容 / Read file content
        let content =
            fs::read(path).with_context(|| format!("read .dat file: {}", path.display()))?;

        // V2Ray .dat 文件格式分析 / V2Ray .dat file format analysis
        // 外层结构：repeated GeoSite 条目 / Outer structure: repeated GeoSite entries
        // 每个 GeoSite 条目包含 / Each GeoSite entry contains:
        //   - tag (string, field tag 0x0A)
        //   - domains (repeated message, field tag 0x12)
        //     每个域名包含 / Each domain contains:
        //       - type (uint64, field tag 0x08)
        //       - value (string, field tag 0x12)

        let mut pos = 0;
        let mut parsed: ParsedGeoSite = Vec::new();

        while pos < content.len() {
            // 读取外层字段标签 / Read outer field tag
            if pos >= content.len() {
                break;
            }

            let field_tag = content[pos];
            pos += 1;

            // 解析 varint 长度 / Parse varint length
            let entry_len = parse_varint(&content, &mut pos)?;

            // 文件被截断（写入中断或读到写了一半的覆盖）：拒绝整份文件，
            // 否则调用方会把读到的那部分当成完整版本，文件里其余的 tag 就被删掉了。
            // A truncated file (an interrupted write, or a half-written overwrite
            // caught in the act) is rejected outright: otherwise the caller takes
            // the part that was read as the complete file and drops every tag the
            // rest of it holds.
            if pos + entry_len > content.len() {
                anyhow::bail!(
                    "truncated .dat file: entry at offset {pos} needs {entry_len} bytes, {} left",
                    content.len() - pos
                );
            }

            let entry_end = pos + entry_len;

            // field_tag = 0x0A 表示 GeoSite 条目 (field 1, wire type 2: string)
            // field_tag = 0x0A indicates GeoSite entry (field 1, wire type 2: string)
            if field_tag == 0x0A {
                let mut tag = String::new();
                let mut matchers: Vec<DomainMatcher> = Vec::new();

                // 解析 GeoSite 条目内容 / Parse GeoSite entry content
                while pos < entry_end {
                    let inner_tag = content[pos];
                    pos += 1;

                    let inner_len = parse_varint(&content, &mut pos)?;

                    if pos + inner_len > entry_end {
                        break;
                    }

                    match inner_tag {
                        // 0x0A: country_code (string, field 1)
                        0x0A => {
                            if let Ok(tag_str) = std::str::from_utf8(&content[pos..pos + inner_len])
                            {
                                tag = tag_str.to_string();
                                tracing::debug!(target = "geosite", tag = %tag_str, "parsed GeoSite country_code");
                            }
                            pos += inner_len;
                        }
                        // 0x12: domain (repeated Domain message, field 2)
                        0x12 => {
                            // V2Ray 的 domain 字段是 repeated Domain 消息
                            // V2Ray's domain field is repeated Domain messages
                            // 每个 Domain 消息包含: type (field 1) 和 value (field 2)
                            // Each Domain message contains: type (field 1) and value (field 2)
                            let domains_data = &content[pos..pos + inner_len];
                            match Self::parse_v2ray_domains(domains_data) {
                                Ok(parsed) => {
                                    let count = parsed.len();
                                    matchers.extend(parsed.into_iter().map(|(m, _)| m));
                                    tracing::debug!(target = "geosite", tag = %tag,
                                                 count = count,
                                                 "parsed domains from V2Ray protobuf format");
                                }
                                Err(err) => {
                                    tracing::warn!(target = "geosite", tag = %tag, error = %err,
                                                  "failed to parse V2Ray domains, skipping tag");
                                }
                            }
                            pos += inner_len;
                        }
                        _ => {
                            // 跳过未知字段 / Skip unknown field
                            pos += inner_len;
                        }
                    }
                }

                // 使用解析好的 matchers / Use parsed matchers
                if !tag.is_empty() && !matchers.is_empty() {
                    tracing::info!(target = "geosite", tag = %tag, 
                                domain_count = matchers.len(),
                                "loaded GeoSite tag with domains");
                    // 将 tag 转换为小写以支持大小写不敏感的匹配 / Convert tag to lowercase for case-insensitive matching
                    let tag_lower = tag.to_lowercase();
                    tracing::debug!(target = "geosite", original_tag = %tag, tag_lower = %tag_lower,
                                 "inserting tag into database");
                    parsed.push((tag_lower, matchers));
                } else if !tag.is_empty() {
                    tracing::warn!(target = "geosite", tag = %tag,
                                  "tag has no valid domains, skipping");
                }
            } else {
                // 跳过未知字段 / Skip unknown field
                pos = entry_end;
            }
        }

        // 根据实际加载的条数重建缓存
        info!(
            target = "geosite",
            loaded_count = parsed.len(),
            "loaded GeoSite data from V2Ray .dat file"
        );
        Ok(parsed)
    }

    /// 解析 JSON 格式的数据文件，不触碰管理器状态
    /// Parse a JSON data file without touching manager state
    ///
    /// 与 [`Self::parse_dat_file`] 对称，同样与 [`Self::apply_source`] 配合：
    /// 调用方在锁外解析，只在替换数据时短暂持写锁。
    /// The counterpart of [`Self::parse_dat_file`], pairing with
    /// [`Self::apply_source`] the same way: callers parse outside the lock and
    /// hold the write lock only while swapping data in.
    pub fn parse_json_file<P: AsRef<Path>>(path: P) -> anyhow::Result<ParsedGeoSite> {
        let path = path.as_ref();
        let content = fs::read_to_string(path)
            .with_context(|| format!("read geosite file: {}", path.display()))?;
        let v2ray_data: V2RayGeoSiteList =
            serde_json::from_str(&content).with_context(|| "parse V2Ray GeoSite JSON format")?;
        Ok(Self::convert_v2ray_to_entries(v2ray_data)
            .into_iter()
            .map(|entry| {
                let normalized = entry.normalized();
                (normalized.tag, normalized.matchers)
            })
            .collect())
    }

    /// 按扩展名选择解析器解析一个数据文件，不触碰管理器状态
    /// Parse a data file with the parser its extension selects, without
    /// touching manager state
    ///
    /// `.dat` 走 V2Ray 二进制解析器，其余按 JSON 读。`tags` 只对 `.dat` 有意义
    /// （二进制格式可以只解出需要的 tag）；JSON 一次读完整份，由调用方挑选。
    /// 格式分派集中在这里：登记进 `sources` 的文件后续会被 `apply_source` 和
    /// `reload_tags_from` 再次读取，三处必须用同一套判定，否则会拿错解析器。
    /// `.dat` uses the V2Ray binary parser and anything else is read as JSON.
    /// `tags` only means something for `.dat`, where the binary format allows
    /// decoding just the wanted tags; JSON is read whole and the caller picks.
    /// Keeping the dispatch in one place matters because a file registered in
    /// `sources` is read again later by `apply_source` and `reload_tags_from`,
    /// and all of them have to agree on which parser a path needs.
    pub fn parse_file<P: AsRef<Path>>(path: P, tags: &[String]) -> anyhow::Result<ParsedGeoSite> {
        let path = path.as_ref();
        let is_dat = path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("dat"));
        if !is_dat {
            return Self::parse_json_file(path);
        }
        if tags.is_empty() {
            Self::parse_dat_file(path)
        } else {
            Self::parse_dat_file_selective(path, tags)
        }
    }

    /// 用一个数据文件的解析结果替换该文件此前贡献的 tag
    /// Replace the tags a data file contributed with its freshly parsed content
    ///
    /// 文件里删掉的 tag 随之消失，其它文件贡献的 tag 保持不变
    /// （`geosite_data_paths` 接受多个文件），查询缓存一并重建。
    /// Tags dropped from the file disappear with it while tags from other files
    /// stay (`geosite_data_paths` accepts several files); the query cache is
    /// rebuilt along the way.
    pub fn apply_source<P: AsRef<Path>>(&mut self, path: P, parsed: ParsedGeoSite) -> usize {
        let key = Self::source_key(path.as_ref());
        let previous = self.sources.remove(&key).unwrap_or_default();

        let mut tags = Vec::with_capacity(parsed.len());
        for (tag, matchers) in parsed {
            self.database.insert(tag.clone(), matchers.into());
            tags.push(tag);
        }

        // 这个文件不再提供的 tag：没有别的文件提供就删掉；还有别的文件提供，
        // 就从那个文件里重新读出来顶上——否则索引里留着的仍是本文件的旧条目，
        // 名义上 tag 还在，命中的却是已经被删掉的数据。多个文件声明同一个 tag
        // 时最后加载的一份生效（与全量加载一致）。
        // For tags this file no longer provides: drop them when no other file
        // provides them, and re-read them from a file that still does otherwise.
        // Without that the index keeps this file's own stale entries, so the tag
        // survives but matches data that was deleted. When several files declare
        // the same tag the last load wins, as with a full load.
        // 先按提供者分组再读：同一个文件顶上多少个 tag 都只解析一次，代价与被删
        // 的 tag 数无关。写锁是整个匹配器共享的，这里多读一遍就是多停顿一次查询。
        // Group by provider before reading: one parse per file however many tags
        // it takes over, so the cost no longer scales with the number of dropped
        // tags. The write lock is shared with matching, so every extra read here
        // is another stall for queries.
        let mut takeovers: FxHashMap<PathBuf, Vec<String>> = FxHashMap::default();
        for tag in previous {
            if tags.contains(&tag) {
                continue;
            }
            match self.other_source_providing(&key, &tag) {
                Some(other) => takeovers.entry(other).or_default().push(tag),
                None => {
                    self.database.remove(&tag);
                }
            }
        }
        for (path, wanted) in takeovers {
            self.reload_tags_from(&path, &wanted);
        }

        let loaded_count = tags.len();
        self.sources.insert(key, tags);

        self.rebuild_cache();
        loaded_count
    }

    /// 找一个仍在提供这个 tag 的其它数据文件；多个候选时取路径最小的一个，
    /// 让结果与哈希表的遍历顺序无关。
    /// Find another data file still providing this tag; with several candidates
    /// the smallest path wins, so the result does not depend on hash order.
    fn other_source_providing(&self, skip: &Path, tag: &str) -> Option<PathBuf> {
        self.sources
            .iter()
            .filter(|(path, provided)| {
                path.as_path() != skip && provided.iter().any(|name| name == tag)
            })
            .map(|(path, _)| path.clone())
            .min()
    }

    /// 从另一个数据文件里重新读出单个 tag；读不出来就保持原样，等那个文件自己
    /// 重载时纠正，总好过留下一个空 tag。
    /// Re-read a single tag from another data file; leave the index as it is when
    /// that fails and let the other file's own reload fix it, which beats leaving
    /// the tag empty.
    fn reload_tags_from(&mut self, path: &Path, wanted: &[String]) {
        match Self::parse_file(path, wanted) {
            Ok(parsed) => {
                let mut taken = 0usize;
                for (tag, matchers) in parsed {
                    if wanted.contains(&tag) {
                        self.database.insert(tag, matchers.into());
                        taken += 1;
                    }
                }
                if taken < wanted.len() {
                    warn!(
                        target = "geosite",
                        path = %path.display(), wanted = wanted.len(), taken,
                        "data file no longer contains every tag it was recorded as providing"
                    );
                }
            }
            Err(e) => {
                warn!(
                    target = "geosite",
                    path = %path.display(), tags = wanted.len(), error = %e,
                    "failed to re-read shared tags, keeping the current entries"
                );
            }
        }
    }

    /// 数据文件的身份：尽量用规范化后的绝对路径，这样配置里写的相对路径与
    /// 监视器事件带来的绝对路径指向同一条记录；无法规范化（文件刚被删掉等）时
    /// 退回原路径。
    /// Identity of a data file: the canonical absolute path where possible, so a
    /// relative path from the configuration and the absolute path a watcher
    /// event carries refer to the same entry; falls back to the path as given
    /// when it cannot be canonicalised (the file was just removed, say).
    fn source_key(path: &Path) -> PathBuf {
        std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    }

    /// 解析 varint / Parse varint
    /// Note: Reserved for future use in dat file parsing
    #[allow(dead_code)]
    fn parse_varint(data: &[u8], pos: &mut usize) -> anyhow::Result<usize> {
        let mut result = 0usize;
        let mut shift = 0;

        loop {
            if *pos >= data.len() {
                anyhow::bail!("unexpected end of file");
            }
            let byte = data[*pos];
            *pos += 1;
            result |= ((byte & 0x7F) as usize) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                break;
            }
        }

        Ok(result)
    }

    /// 从 .dat 文件按需加载指定的 GeoSite tags / Load specified GeoSite tags from .dat file on-demand
    ///
    /// # 参数 / Parameters
    /// - `path`: .dat 文件路径 / .dat file path
    /// - `tags`: 需要加载的 tag 列表 / List of tags to load
    ///
    /// # 返回 / Returns
    /// 返回实际加载的条目数量 / Returns the number of entries actually loaded
    ///
    /// # 错误 / Errors
    /// 如果文件不存在或格式错误，返回错误 / Returns error if file doesn't exist or format is invalid
    pub fn load_from_dat_file_selective<P: AsRef<Path>>(
        &mut self,
        path: P,
        tags: &[String],
    ) -> anyhow::Result<usize> {
        let path = path.as_ref();
        let parsed = Self::parse_dat_file_selective(path, tags)?;
        Ok(self.apply_source(path, parsed))
    }

    /// 按需解析 .dat 文件，不触碰管理器状态
    /// Parse the requested tags out of a .dat file without touching manager state
    ///
    /// 与 [`Self::apply_source`] 配合使用，见 [`Self::parse_dat_file`]。
    /// Pairs with [`Self::apply_source`], see [`Self::parse_dat_file`].
    pub fn parse_dat_file_selective<P: AsRef<Path>>(
        path: P,
        tags: &[String],
    ) -> anyhow::Result<ParsedGeoSite> {
        if tags.is_empty() {
            return Ok(Vec::new());
        }

        // Pre-process tags: split `tag@attr` syntax into (base, attr_filter)
        // Map: base_tag_lower → Vec<(store_tag_lower, Option<attr_filter>)>
        let mut tag_requests: FxHashMap<String, Vec<(String, Option<String>)>> =
            FxHashMap::default();
        for tag in tags {
            let (base, attr) = split_tag_attr(tag);
            tag_requests
                .entry(base.to_lowercase())
                .or_default()
                .push((tag.to_lowercase(), attr.map(|a| a.to_lowercase())));
        }

        info!(target = "geosite", requested_tags = ?tags,
             "loading GeoSite data selectively from .dat file");

        // 读取文件内容 / Read file content
        let content = fs::read(path.as_ref())
            .with_context(|| format!("read .dat file: {}", path.as_ref().display()))?;

        let mut pos = 0;
        let mut parsed: ParsedGeoSite = Vec::new();

        while pos < content.len() {
            if pos >= content.len() {
                break;
            }

            let field_tag = content[pos];
            pos += 1;

            let entry_len = parse_varint(&content, &mut pos)?;

            // 截断的文件同样整份拒绝，理由见 parse_dat_file
            // A truncated file is rejected here too, see parse_dat_file
            if pos + entry_len > content.len() {
                anyhow::bail!(
                    "truncated .dat file: entry at offset {pos} needs {entry_len} bytes, {} left",
                    content.len() - pos
                );
            }

            let entry_end = pos + entry_len;

            // field_tag = 0x0A 表示 GeoSite 条目
            if field_tag == 0x0A {
                let mut tag = String::new();

                // 先解析 tag，判断是否需要加载 / Parse tag first to check if we need to load it
                let temp_pos = pos;
                // Clone matching requests out of the map to release the borrow before mutating self
                let matching_requests: Option<Vec<(String, Option<String>)>> = loop {
                    if pos >= entry_end {
                        break None;
                    }
                    let inner_tag = content[pos];
                    pos += 1;
                    let inner_len = parse_varint(&content, &mut pos)?;
                    if pos + inner_len > entry_end {
                        break None;
                    }
                    // 0x0A: tag/country_code (string, field 1)
                    if inner_tag == 0x0A {
                        if let Ok(tag_str) = std::str::from_utf8(&content[pos..pos + inner_len]) {
                            tag = tag_str.to_string();
                            let tag_lower = tag.to_lowercase();
                            // Match against base tags (supports `@attr` split)
                            if let Some(reqs) = tag_requests.get(&tag_lower) {
                                debug!(target = "geosite", tag = %tag_str,
                                      "loading requested tag");
                                break Some(reqs.clone());
                            } else {
                                debug!(target = "geosite", tag = %tag_str,
                                       "skipping unwanted tag");
                            }
                        }
                        break None;
                    }
                    pos += inner_len;
                };

                if let Some(requests) = matching_requests {
                    // 重新解析整个条目，提取 domains + attributes
                    pos = temp_pos;
                    let mut all_domains: Vec<(DomainMatcher, Vec<String>)> = Vec::new();

                    while pos < entry_end {
                        let inner_tag = content[pos];
                        pos += 1;
                        let inner_len = parse_varint(&content, &mut pos)?;
                        if pos + inner_len > entry_end {
                            break;
                        }
                        match inner_tag {
                            0x0A => {
                                pos += inner_len;
                            }
                            0x12 => {
                                let domains_data = &content[pos..pos + inner_len];
                                match Self::parse_v2ray_domains(domains_data) {
                                    Ok(parsed) => {
                                        all_domains.extend(parsed);
                                    }
                                    Err(err) => {
                                        warn!(target = "geosite", tag = %tag, error = %err,
                                             "failed to parse V2Ray domains, skipping domain entry");
                                    }
                                }
                                pos += inner_len;
                            }
                            _ => {
                                pos += inner_len;
                            }
                        }
                    }

                    // For each request, apply attribute filter and store under original tag
                    for (store_tag, attr_filter) in &requests {
                        let matchers: Vec<DomainMatcher> = all_domains
                            .iter()
                            .filter(|(_, attrs)| match attr_filter {
                                None => true,
                                Some(f) => attr_filter_matches(attrs, f),
                            })
                            .cloned()
                            .map(|(m, _)| m)
                            .collect();

                        if !matchers.is_empty() {
                            info!(target = "geosite", tag = %store_tag,
                                  domain_count = matchers.len(),
                                  attr_filter = ?attr_filter,
                                  "loaded GeoSite tag with domains");
                            parsed.push((store_tag.clone(), matchers));
                        } else {
                            warn!(target = "geosite", tag = %store_tag,
                                  attr_filter = ?attr_filter,
                                  "no domains matched attribute filter");
                        }
                    }
                } else {
                    pos = entry_end;
                }
            } else {
                pos = entry_end;
            }
        }

        info!(
            target = "geosite",
            loaded_count = parsed.len(),
            requested_count = tags.len(),
            "selectively loaded GeoSite data from .dat file"
        );

        Ok(parsed)
    }

    /// 解析 .dat 格式的域名列表 / Parse domain list in .dat format
    /// Note: Reserved for future use in dat file parsing
    #[allow(dead_code)]
    #[allow(clippy::regex_creation_in_loops)]
    fn parse_dat_domain_list(&self, data: &[u8]) -> anyhow::Result<Vec<DomainMatcher>> {
        let mut matchers = Vec::new();
        let mut pos = 0;

        while pos < data.len() {
            // 读取域名类型 / Read domain type
            let domain_type = data[pos];
            pos += 1;

            // 读取域名长度 / Read domain length
            if pos + 2 > data.len() {
                break;
            }
            let domain_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
            pos += 2;

            if pos + domain_len > data.len() {
                anyhow::bail!("invalid domain data: incomplete domain string");
            }

            // 读取域名字符串 / Read domain string
            let domain = String::from_utf8_lossy(&data[pos..pos + domain_len]).to_string();
            pos += domain_len;

            // 根据类型创建匹配器 / Create matcher based on type
            let matcher = match domain_type {
                dat_format::TYPE_FULL => DomainMatcher::Full(domain),
                dat_format::TYPE_SUBDOMAIN => DomainMatcher::Suffix(domain),
                dat_format::TYPE_KEYWORD => DomainMatcher::Keyword(domain),
                dat_format::TYPE_REGEX => match RegexBuilder::new(&domain)
                    .size_limit(1_000_000) // 1MB state space limit
                    .dfa_size_limit(1_000_000) // 1MB DFA limit
                    .build()
                {
                    Ok(re) => DomainMatcher::Regex(re),
                    Err(err) => {
                        warn!(target = "geosite", pattern = %domain, error = %err,
                                 "invalid regex pattern, using empty regex");
                        DomainMatcher::Regex(Regex::new(r"^$").unwrap())
                    }
                },
                _ => {
                    warn!(target = "geosite", type = domain_type, 
                         "unknown domain type, using suffix matcher");
                    DomainMatcher::Suffix(domain)
                }
            };

            matchers.push(matcher);
        }

        Ok(matchers)
    }

    /// 解析 V2Ray protobuf 格式的 Domain 消息列表 / Parse V2Ray protobuf format Domain message list
    ///
    /// V2Ray .dat 文件中的 domains 字段是 repeated Domain 消息
    /// The domains field in V2Ray .dat file is repeated Domain messages
    /// 每个 Domain 消息包含: type (field 1, varint) 和 value (field 2, string)
    /// Each Domain message contains: type (field 1, varint) and value (field 2, string)
    /// 解析 V2Ray protobuf 格式的 Domain 消息列表 / Parse V2Ray protobuf format Domain message list
    ///
    /// V2Ray .dat 文件中的 domains 字段是 repeated Domain 消息
    /// The domains field in V2Ray .dat file is repeated Domain messages
    /// 每个 Domain 消息包含: type (field 1, varint) 和 value (field 2, string)
    /// Each Domain message contains: type (field 1, varint) and value (field 2, string)
    /// Returns (DomainMatcher, attribute_keys) pairs — attribute keys enable `@attr` filtering
    #[allow(clippy::regex_creation_in_loops)]
    fn parse_v2ray_domains(data: &[u8]) -> anyhow::Result<Vec<(DomainMatcher, Vec<String>)>> {
        let mut results = Vec::new();
        let mut pos = 0;

        let mut current_matcher: Option<DomainMatcher> = None;
        let mut current_attrs: Vec<String> = Vec::new();

        tracing::debug!(
            target = "geosite",
            data_len = data.len(),
            "starting to parse V2Ray domains"
        );

        while pos < data.len() {
            // 读取 field tag 和 wire type / Read field tag and wire type
            let field_tag = data[pos] >> 3;
            let wire_type = data[pos] & 0x07;
            pos += 1;

            match field_tag {
                1 => {
                    // field 1: type (varint, wire_type 0)
                    if wire_type != 0 {
                        anyhow::bail!("invalid wire type for type field");
                    }
                    let domain_type = parse_varint(data, &mut pos)?;

                    // 读取 field 2: value (string, wire_type 2)
                    if pos >= data.len() || data[pos] >> 3 != 2 {
                        anyhow::bail!("missing value field after type field");
                    }
                    pos += 1; // skip field tag

                    let value_len = parse_varint(data, &mut pos)?;

                    if pos + value_len > data.len() {
                        anyhow::bail!("invalid domain data: incomplete value string");
                    }

                    let domain_value =
                        String::from_utf8_lossy(&data[pos..pos + value_len]).to_string();
                    pos += value_len;

                    // 根据 V2Ray Domain.Type 创建匹配器 / Create matcher based on V2Ray Domain.Type
                    let matcher = match domain_type {
                        0 => DomainMatcher::Keyword(domain_value), // Plain
                        1 => {
                            // Regex
                            match RegexBuilder::new(&domain_value)
                                .size_limit(1_000_000)
                                .dfa_size_limit(1_000_000)
                                .build()
                            {
                                Ok(re) => DomainMatcher::Regex(re),
                                Err(err) => {
                                    warn!(target = "geosite", pattern = %domain_value, error = %err,
                                         "invalid regex pattern, using empty regex");
                                    DomainMatcher::Regex(Regex::new(r"^$").unwrap())
                                }
                            }
                        }
                        2 => {
                            // RootDomain - 转换为 Suffix 匹配器 / Convert to Suffix matcher
                            DomainMatcher::Suffix(format!(".{}", domain_value))
                        }
                        3 => DomainMatcher::Full(domain_value), // Full
                        _ => {
                            warn!(target = "geosite", type = domain_type,
                                 "unknown V2Ray domain type, using full matcher");
                            DomainMatcher::Full(domain_value)
                        }
                    };
                    current_matcher = Some(matcher);
                }
                2 => {
                    // field 2: value (string, wire_type 2) — standalone, skip
                    if wire_type != 2 {
                        anyhow::bail!("invalid wire type for value field");
                    }
                    let value_len = parse_varint(data, &mut pos)?;
                    if pos + value_len > data.len() {
                        anyhow::bail!("invalid domain data: incomplete value string");
                    }
                    pos += value_len;
                }
                3 => {
                    // field 3: attribute (repeated Attribute message, wire_type 2)
                    // Domain.Attribute { string key = 1; oneof typed_value { ... } }
                    if wire_type != 2 {
                        anyhow::bail!("invalid wire type for attribute field");
                    }
                    let attr_len = parse_varint(data, &mut pos)?;
                    if pos + attr_len > data.len() {
                        anyhow::bail!("invalid domain data: incomplete attribute");
                    }
                    if let Some(key) = parse_attribute_key(&data[pos..pos + attr_len]) {
                        current_attrs.push(key);
                    }
                    pos += attr_len;
                }
                _ => {
                    // 跳过未知字段 / Skip unknown field
                    match wire_type {
                        0 => {
                            parse_varint(data, &mut pos)?;
                        }
                        1 => {
                            if pos + 8 > data.len() {
                                anyhow::bail!("invalid domain data: incomplete fixed64");
                            }
                            pos += 8;
                        }
                        5 => {
                            if pos + 4 > data.len() {
                                anyhow::bail!("invalid domain data: incomplete fixed32");
                            }
                            pos += 4;
                        }
                        2 => {
                            let len = parse_varint(data, &mut pos)?;
                            if pos + len > data.len() {
                                anyhow::bail!("invalid domain data: incomplete length-delimited");
                            }
                            pos += len;
                        }
                        _ => {
                            anyhow::bail!("unknown wire type: {}", wire_type);
                        }
                    }
                }
            }
        }

        if let Some(matcher) = current_matcher.take() {
            results.push((matcher, std::mem::take(&mut current_attrs)));
        }

        tracing::debug!(
            target = "geosite",
            result_count = results.len(),
            "parsed V2Ray domains"
        );

        Ok(results)
    }

    /// 从 V2Ray 格式字符串加载 GeoSite 数据 / Load GeoSite data from V2Ray format string
    ///
    /// # 参数 / Parameters
    /// - `json_str`: JSON 字符串 / JSON string
    ///
    /// # 返回 / Returns
    /// 返回加载的条目数量 / Returns the number of loaded entries
    ///
    /// # 错误 / Errors
    /// 如果 JSON 格式错误，返回错误 / Returns error if JSON format is invalid
    pub fn load_from_v2ray_string(&mut self, json_str: &str) -> anyhow::Result<usize> {
        let v2ray_data: V2RayGeoSiteList =
            serde_json::from_str(json_str).with_context(|| "parse V2Ray GeoSite JSON format")?;

        let count = v2ray_data.entries.len();

        let entries = Self::convert_v2ray_to_entries(v2ray_data);

        // 逐个添加条目，保留现有数据 / Add entries one by one, preserving existing data
        for entry in entries {
            self.add_entry(entry);
        }

        // 根据实际加载的条数重建缓存
        self.rebuild_cache();

        Ok(count)
    }

    /// 转换 V2Ray 格式为 GeoSiteEntry 列表 / Convert V2Ray format to GeoSiteEntry list
    ///
    /// 写法与 V2Ray 一致：`domain:` 和不带前缀的值匹配域名本身及其所有子域名，`full:` 只匹配域名本身，
    /// `keyword:` 按关键词、`regexp:` 按正则匹配；不带前缀且含 `*` 的值按通配符转成正则。
    /// 前缀不认识、没有值或正则无效的条目会跳过并告警，不再留下永远匹配不到（空值则匹配一切）的条目。
    /// Entries are written as in V2Ray: `domain:` and unprefixed values match the domain and every
    /// subdomain, `full:` the domain only, `keyword:` a keyword and `regexp:` a regular expression; an
    /// unprefixed value containing `*` becomes a wildcard regex. An entry with an unknown prefix, no
    /// value or an invalid regex is skipped with a warning, instead of staying as an entry that never
    /// matches (or, when empty, matches everything).
    fn convert_v2ray_to_entries(v2ray_data: V2RayGeoSiteList) -> Vec<GeoSiteEntry> {
        v2ray_data
            .entries
            .into_iter()
            .map(|v2ray_entry| {
                // 分类名转小写，和 .dat 一样：查找时按小写查 / Tags are lower-cased, as for .dat:
                // lookups use the lower-cased tag
                let tag = v2ray_entry.tag.to_ascii_lowercase();
                let mut skipped = 0usize;
                let mut first_skipped = None;
                let matchers = v2ray_entry
                    .domains
                    .into_iter()
                    .filter_map(|domain| {
                        let matcher = Self::v2ray_json_matcher(&domain);
                        if matcher.is_none() {
                            skipped += 1;
                            first_skipped.get_or_insert(domain);
                        }
                        matcher
                    })
                    .collect();
                if let Some(example) = first_skipped {
                    warn!(
                        target = "geosite",
                        tag = %tag,
                        skipped,
                        example = %example,
                        "skipped GeoSite JSON entries that cannot match: unknown prefix, no value or invalid regex"
                    );
                }

                GeoSiteEntry { tag, matchers }
            })
            .collect()
    }

    /// 一条 V2Ray JSON 域名对应的匹配器；前缀不认识、没有值或正则无效时为 `None`。
    /// 通配符在转成正则之前转小写：其余的值由 `GeoSiteEntry::normalized` 转，正则它转不了。
    /// The matcher for one V2Ray JSON domain entry; `None` for an unknown prefix, no value or an
    /// invalid regex. A wildcard is lower-cased before it becomes a regex: `GeoSiteEntry::normalized`
    /// lower-cases the other values but cannot reach into a regex.
    fn v2ray_json_matcher(entry: &str) -> Option<DomainMatcher> {
        let (prefix, value) = match entry.split_once(':') {
            Some((prefix, value)) => (Some(prefix), value),
            None => (None, entry),
        };
        if value.is_empty() {
            return None;
        }
        let build_regex = |pattern: &str| {
            RegexBuilder::new(pattern)
                .size_limit(1_000_000)
                .dfa_size_limit(1_000_000)
                .build()
                .ok()
                .map(DomainMatcher::Regex)
        };
        match prefix {
            Some("domain") => Some(DomainMatcher::Suffix(value.to_string())),
            Some("full") => Some(DomainMatcher::Full(value.to_string())),
            Some("keyword") => Some(DomainMatcher::Keyword(value.to_string())),
            Some("regexp") => build_regex(value),
            Some(_) => None,
            None if value.contains('*') => {
                let pattern = value
                    .to_ascii_lowercase()
                    .replace('.', r"\.")
                    .replace('*', ".*");
                build_regex(&format!("^{}$", pattern))
            }
            None => Some(DomainMatcher::Suffix(value.to_string())),
        }
    }
}

/// 启动 GeoSite 数据文件热重载监控 / Start GeoSite data file hot-reload monitoring
///
/// # 参数 / Parameters
/// - `paths`: GeoSite 数据文件路径列表 / GeoSite data file path list
/// - `manager`: GeoSiteManager 实例（通过 Arc 共享）/ GeoSiteManager instance (shared via Arc)
/// - `tags`: 需要加载的 tag 列表（空表示全部加载）/ List of tags to load (empty means load all)
pub fn spawn_geosite_watcher(
    paths: Vec<PathBuf>,
    manager: Arc<RwLock<GeoSiteManager>>,
    tags: Vec<String>,
) {
    if paths.is_empty() {
        return;
    }

    // 使用阻塞线程持有watcher，避免异步生命周期问题
    // Use blocking thread to hold watcher, avoiding async lifetime issues
    thread::spawn(move || {
        if let Err(err) = run_geosite_watcher(paths, manager, tags) {
            warn!(target = "geosite_watcher", error = %err, "GeoSite watcher exited with error");
        }
    });
}

/// 运行 GeoSite watcher / Run GeoSite watcher
fn run_geosite_watcher(
    paths: Vec<PathBuf>,
    manager: Arc<RwLock<GeoSiteManager>>,
    tags: Vec<String>,
) -> notify::Result<()> {
    // Watch parent directories instead of individual files.
    // Linux inotify watches inodes; atomic replacement (mv newfile oldfile)
    // creates a new inode that would be missed when watching files directly.
    // By watching parent directories, we capture IN_MOVED_TO/IN_CREATE events
    // for the target filenames, properly detecting atomic replacements.

    // Collect unique parent directories and their target filenames
    let mut dir_watches: FxHashMap<PathBuf, Vec<std::ffi::OsString>> = FxHashMap::default();
    for p in &paths {
        let parent = p
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .to_path_buf();
        let fname = p.file_name().map(|s| s.to_os_string()).unwrap_or_default();
        dir_watches.entry(parent).or_default().push(fname);
    }

    let (tx, rx) = std::sync::mpsc::channel();
    let mut watcher: RecommendedWatcher = Watcher::new(tx, Config::default())?;

    // Watch all unique parent directories
    for (dir, file_names) in &dir_watches {
        watcher.watch(dir, RecursiveMode::NonRecursive)?;
        info!(target = "geosite_watcher", path = %dir.display(), filenames = ?file_names, "watching GeoSite file parent directory (atomic-replacement safe)");
    }

    info!(target = "geosite_watcher", "GeoSite watcher started");

    // Build a set of target filenames for quick event matching
    let target_filenames: FxHashSet<std::ffi::OsString> = dir_watches
        .values()
        .flat_map(|v| v.iter().cloned())
        .collect();

    for res in rx {
        match res {
            Ok(event) => {
                // Check if the event is for any file we care about
                let is_target_file = event.paths.iter().any(|p| {
                    p.file_name()
                        .is_some_and(|fname| target_filenames.contains(fname))
                });
                if !is_target_file {
                    continue;
                }

                // 仅在数据更改时重载 / Only reload on data changes
                if !event.kind.is_modify() && !event.kind.is_create() {
                    continue;
                }

                // Find the matching original path for this event
                let matching_path = event.paths.iter().find(|p| {
                    p.file_name()
                        .is_some_and(|fname| target_filenames.contains(fname))
                });
                let path = match matching_path {
                    Some(p) => p.clone(),
                    None => continue,
                };

                // 简单的重试机制来处理文件写入竞争 / Simple retry mechanism to handle file write races
                let mut retries = 5;
                while retries > 0 {
                    // parking_lot::RwLock::write() 返回 guard 直接，不会中毒
                    // parking_lot::RwLock does not have poison state
                    // 两种格式走同一条路：按扩展名选解析器，在锁外读完，再短暂
                    // 持写锁按来源替换。此前 JSON 分支是整库重载，会把别的文件
                    // 贡献的 tag 连同来源记录一起清空，而且整个文件的读取与解析
                    // 都在写锁内。
                    // Both formats take one path: the extension picks the parser,
                    // the file is read outside the lock, and the write lock is
                    // held only for the replace-by-source. The JSON branch used
                    // to reload the whole database, wiping the tags other files
                    // contributed along with their source records, and it read
                    // and parsed the whole file under the write lock.
                    let load_result = GeoSiteManager::parse_file(&path, &tags)
                        .map(|parsed| manager.write().apply_source(&path, parsed));

                    match load_result {
                        Ok(loaded_count) => {
                            info!(target = "geosite_watcher", path = %path.display(),
                                 loaded_count = loaded_count,
                                 "GeoSite data reloaded");
                            break;
                        }
                        Err(err) => {
                            retries -= 1;
                            if retries == 0 {
                                warn!(target = "geosite_watcher", path = %path.display(),
                                     error = %err,
                                     "GeoSite reload failed, keeping old data");
                            } else {
                                // 稍等后重试 / Wait a bit and retry
                                std::thread::sleep(Duration::from_millis(100));
                            }
                        }
                    }
                }
            }
            Err(err) => {
                warn!(target = "geosite_watcher", error = %err, "watcher event error");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_varint(mut value: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        loop {
            let byte = (value & 0x7F) as u8;
            value >>= 7;
            if value == 0 {
                bytes.push(byte);
                break;
            }
            bytes.push(byte | 0x80);
        }
        bytes
    }

    fn encode_varint_field(field_number: u8, value: usize) -> Vec<u8> {
        // wire_type 0 (varint): (field_number << 3) | wire_type
        let mut result = vec![field_number << 3];
        result.extend(encode_varint(value));
        result
    }

    fn encode_ld(field_number: u8, data: &[u8]) -> Vec<u8> {
        let mut result = vec![(field_number << 3) | 2];
        result.extend(encode_varint(data.len()));
        result.extend_from_slice(data);
        result
    }

    fn encode_str(field_number: u8, s: &str) -> Vec<u8> {
        encode_ld(field_number, s.as_bytes())
    }

    /// Build a Domain protobuf message
    fn build_domain(domain_type: usize, value: &str, attrs: &[&str]) -> Vec<u8> {
        let mut msg = encode_varint_field(1, domain_type);
        msg.extend(encode_str(2, value));
        for attr in attrs {
            let attr_msg = encode_str(1, attr); // Attribute.key
            msg.extend(encode_ld(3, &attr_msg)); // repeated attribute
        }
        msg
    }

    /// Build a GeoSite entry
    fn build_geosite(tag: &str, domains: &[Vec<u8>]) -> Vec<u8> {
        let mut msg = encode_str(1, tag);
        for d in domains {
            msg.extend(encode_ld(2, d));
        }
        msg
    }

    /// Build a GeoSiteList (.dat file content)
    fn build_dat(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut result = Vec::new();
        for entry in entries {
            result.extend(encode_ld(1, entry));
        }
        result
    }

    fn write_dat(dir: &tempfile::TempDir, entries: &[Vec<u8>]) -> PathBuf {
        let path = dir.path().join("geosite.dat");
        std::fs::write(&path, build_dat(entries)).unwrap();
        path
    }

    #[test]
    fn dat_reload_drops_tags_removed_from_the_file() {
        // The .dat loaders used to insert into the live table without clearing
        // it, so a tag deleted from the file kept matching after a reload.
        // .dat 加载器曾直接往现有表里插入而不清空：文件里删掉的 tag 重载后仍然命中。
        let dir = tempfile::tempdir().unwrap();
        let path = write_dat(
            &dir,
            &[
                build_geosite("CN", &[build_domain(2, "baidu.com", &[])]),
                build_geosite("ADS", &[build_domain(2, "doubleclick.net", &[])]),
            ],
        );
        let mut manager = GeoSiteManager::new();
        manager.load_from_dat_file(&path).unwrap();
        assert!(manager.matches("ads", "www.doubleclick.net"));

        write_dat(
            &dir,
            &[build_geosite("CN", &[build_domain(2, "qq.com", &[])])],
        );
        manager.load_from_dat_file(&path).unwrap();

        assert!(
            !manager.matches("ads", "www.doubleclick.net"),
            "a tag removed from the file must stop matching"
        );
        assert!(!manager.matches("cn", "www.baidu.com"));
        assert!(manager.matches("cn", "www.qq.com"));
    }

    #[test]
    fn corrupt_dat_reload_keeps_previous_data_intact() {
        // A file that fails to parse must leave the previous data untouched:
        // no entries from the bad file, nothing from the old data lost.
        // 解析失败的文件不能动现有数据：坏文件里的条目一个都不进来，旧数据一个都不丢。
        let dir = tempfile::tempdir().unwrap();
        let path = write_dat(
            &dir,
            &[build_geosite("OLD", &[build_domain(2, "old.example", &[])])],
        );
        let mut manager = GeoSiteManager::new();
        manager.load_from_dat_file(&path).unwrap();

        // One good entry followed by an unterminated varint.
        let mut corrupt =
            build_dat(&[build_geosite("NEW", &[build_domain(2, "new.example", &[])])]);
        corrupt.extend_from_slice(&[0x0A, 0xFF]);
        std::fs::write(&path, corrupt).unwrap();

        manager
            .load_from_dat_file(&path)
            .expect_err("corrupt file must be rejected");
        assert!(
            manager.matches("old", "www.old.example"),
            "previous data must survive a failed reload"
        );
        assert!(
            !manager.matches("new", "www.new.example"),
            "nothing from the failed file may leak into the live table"
        );
    }

    /// 配置里写相对路径、监视器事件给绝对路径，两者必须指向同一条记录，
    /// 否则删除动作永远打不中启动时那次加载。
    /// A relative path from the configuration and the absolute path a watcher
    /// event carries must refer to the same entry, or the removal never matches
    /// the load that happened at startup.
    #[test]
    fn dat_reload_matches_the_same_file_through_a_different_path_spelling() {
        let dir = tempfile::tempdir().unwrap();
        let absolute = write_dat(
            &dir,
            &[
                build_geosite("CN", &[build_domain(2, "baidu.com", &[])]),
                build_geosite("ADS", &[build_domain(2, "doubleclick.net", &[])]),
            ],
        );
        // 同一个文件的另一种写法：绕一层子目录再退回来。Rust 的 Path 比较会规范化
        // 掉 "."，但不会规范化 ".."，正好模拟配置里的相对路径与监视器给出的绝对
        // 路径指向同一个文件却不相等的情况。
        // Another spelling of the same file, via a subdirectory and back. Rust's
        // Path comparison normalises "." away but not "..", which reproduces a
        // relative path from the configuration and the absolute path a watcher
        // reports pointing at one file without comparing equal.
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let indirect = dir.path().join("sub").join("..").join("geosite.dat");

        let mut manager = GeoSiteManager::new();
        manager.load_from_dat_file(&indirect).unwrap();
        assert!(manager.matches("ads", "www.doubleclick.net"));

        write_dat(
            &dir,
            &[build_geosite("CN", &[build_domain(2, "qq.com", &[])])],
        );
        manager.load_from_dat_file(&absolute).unwrap();

        assert!(
            !manager.matches("ads", "www.doubleclick.net"),
            "the same file under another spelling must count as the same source"
        );
        assert!(manager.matches("cn", "www.qq.com"));
    }

    /// 同时配置 .dat 和 .json 时，重载 JSON 不能清掉 .dat 贡献的 tag。此前
    /// JSON 走的是整库重载，会把数据表和来源记录一起清空——tag 消失之外，来源
    /// 记录也没了，下一次 .dat 重载连"删掉已移除 tag"的能力都失效。
    /// With a .dat and a .json configured together, reloading the JSON must not
    /// wipe the tags the .dat contributed. The JSON path used to reload the
    /// whole database, clearing both the table and the source records, so the
    /// tag vanished and the next .dat reload also lost its ability to drop tags
    /// the file had removed.
    #[test]
    fn reloading_a_json_file_keeps_the_tags_a_dat_file_provides() {
        let dir = tempfile::tempdir().unwrap();
        let dat = dir.path().join("a.dat");
        let json = dir.path().join("b.json");
        std::fs::write(
            &dat,
            build_dat(&[build_geosite("CN", &[build_domain(2, "baidu.com", &[])])]),
        )
        .unwrap();
        let json_body = |domain: &str| {
            format!(r#"{{"entries":[{{"tag":"ads","domains":["domain:{domain}"]}}]}}"#)
        };
        std::fs::write(&json, json_body("doubleclick.net")).unwrap();

        let mut manager = GeoSiteManager::new();
        manager.load_from_v2ray_file(&dat).unwrap();
        manager.load_from_v2ray_file(&json).unwrap();
        assert!(manager.matches("cn", "www.baidu.com"));
        assert!(manager.matches("ads", "doubleclick.net"));

        // 只有 JSON 变了 / only the JSON changed
        std::fs::write(&json, json_body("ads.example")).unwrap();
        manager.load_from_v2ray_file(&json).unwrap();

        assert!(
            manager.matches("cn", "www.baidu.com"),
            "a JSON reload must not take the .dat file's tags with it"
        );
        assert!(manager.matches("ads", "ads.example"));
        assert!(
            !manager.matches("ads", "doubleclick.net"),
            "the JSON file's own removed domain must be gone"
        );

        // 来源记录还在，所以 .dat 仍然能删掉自己移除的 tag
        // The source record survives, so the .dat can still drop a tag it removed
        std::fs::write(&dat, build_dat(&[])).unwrap();
        manager.load_from_v2ray_file(&dat).unwrap();
        assert!(
            !manager.has_tag("cn"),
            "the .dat source record must survive a JSON reload"
        );
    }

    /// 两个文件都声明同一个 tag 时，重载其中一个不能把另一个的数据带走。
    /// When two files declare the same tag, reloading one must not take the
    /// other file's data with it.
    #[test]
    fn reloading_one_file_keeps_a_tag_another_file_still_provides() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.dat");
        let b = dir.path().join("b.dat");
        std::fs::write(
            &a,
            build_dat(&[
                build_geosite("ADS", &[build_domain(2, "doubleclick.net", &[])]),
                build_geosite("ONLY-A", &[build_domain(2, "only-a.example", &[])]),
            ]),
        )
        .unwrap();
        std::fs::write(
            &b,
            build_dat(&[build_geosite("ADS", &[build_domain(2, "ads.example", &[])])]),
        )
        .unwrap();

        let mut manager = GeoSiteManager::new();
        manager.load_from_dat_file(&a).unwrap();
        manager.load_from_dat_file(&b).unwrap();

        // a.dat 去掉 ads，b.dat 原封不动 / ads leaves a.dat, b.dat is untouched
        std::fs::write(
            &a,
            build_dat(&[build_geosite(
                "ONLY-A",
                &[build_domain(2, "only-a.example", &[])],
            )]),
        )
        .unwrap();
        manager.load_from_dat_file(&a).unwrap();

        assert!(
            manager.has_tag("ads"),
            "a tag another file still provides must survive"
        );
        assert!(manager.matches("only-a", "www.only-a.example"));
    }

    /// 后加载的文件删掉共享 tag 之后，索引里必须换成仍在声明它的那个文件的数据，
    /// 而不是留着被删掉的那份。
    /// When the file that loaded last drops a shared tag, the index must fall
    /// back to the data of the file still declaring it instead of keeping the
    /// entries that were just deleted.
    #[test]
    fn dropping_a_shared_tag_falls_back_to_the_file_still_providing_it() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.dat");
        let b = dir.path().join("b.dat");
        std::fs::write(
            &a,
            build_dat(&[build_geosite(
                "ADS",
                &[build_domain(2, "doubleclick.net", &[])],
            )]),
        )
        .unwrap();
        std::fs::write(
            &b,
            build_dat(&[build_geosite("ADS", &[build_domain(2, "ads.example", &[])])]),
        )
        .unwrap();

        let mut manager = GeoSiteManager::new();
        manager.load_from_dat_file(&a).unwrap();
        // b.dat 后加载，此刻 ads 命中的是 b.dat 的数据
        // b.dat loads last, so ads matches b.dat's data at this point
        manager.load_from_dat_file(&b).unwrap();
        assert!(manager.matches("ads", "www.ads.example"));

        // b.dat 去掉 ads，只剩 a.dat 在提供 / ads leaves b.dat, only a.dat provides it
        std::fs::write(&b, build_dat(&[])).unwrap();
        manager.load_from_dat_file(&b).unwrap();

        assert!(
            manager.matches("ads", "www.doubleclick.net"),
            "the remaining file's data must be the one serving the tag"
        );
        assert!(
            !manager.matches("ads", "www.ads.example"),
            "entries from the file that dropped the tag must not survive"
        );
    }

    /// watcher 路径：JSON 文件变更触发的重载，不能带走 .dat 贡献的 tag。
    /// 此前 watcher 的 JSON 分支走整库重载，会把数据表和来源记录一起清空；
    /// 这条用例直接驱动真实的 watcher 线程，而不是绕开它调加载函数。
    /// The watcher path: a reload triggered by a JSON file changing must not
    /// take the tags a .dat contributed with it. The watcher's JSON branch used
    /// to reload the whole database, clearing the table and the source records
    /// together. This drives the real watcher thread instead of going around it
    /// through the loader.
    #[test]
    fn the_watcher_reloading_json_keeps_the_tags_a_dat_file_provides() {
        let dir = tempfile::tempdir().unwrap();
        let dat = dir.path().join("a.dat");
        let json = dir.path().join("b.json");
        std::fs::write(
            &dat,
            build_dat(&[build_geosite("CN", &[build_domain(2, "baidu.com", &[])])]),
        )
        .unwrap();
        std::fs::write(
            &json,
            r#"{"entries":[{"tag":"ads","domains":["domain:before.example"]}]}"#,
        )
        .unwrap();

        let manager = Arc::new(RwLock::new(GeoSiteManager::new()));
        {
            let mut guard = manager.write();
            guard.load_from_v2ray_file(&dat).unwrap();
            guard.load_from_v2ray_file(&json).unwrap();
        }
        assert!(manager.read().matches("cn", "www.baidu.com"));

        spawn_geosite_watcher(
            vec![dat.clone(), json.clone()],
            Arc::clone(&manager),
            Vec::new(),
        );

        // watcher 监视父目录，先让它把 watch 装上再写文件
        // The watcher watches the parent directory; let it install the watch
        // before the file changes.
        std::thread::sleep(std::time::Duration::from_millis(200));
        std::fs::write(
            &json,
            r#"{"entries":[{"tag":"ads","domains":["domain:after.example"]}]}"#,
        )
        .unwrap();

        // 轮询到重载生效为止，命中即退出；只有 watcher 真的坏了才会等满
        // Poll until the reload lands and leave as soon as it does; only a
        // broken watcher waits the whole deadline.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            if manager.read().matches("ads", "after.example") {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }

        let guard = manager.read();
        assert!(
            guard.matches("ads", "after.example"),
            "the watcher must reload the changed JSON file"
        );
        assert!(
            guard.matches("cn", "www.baidu.com"),
            "a watcher JSON reload must not take the .dat file's tags with it"
        );
    }

    /// 顶替共享 tag 时必须按扩展名选解析器。JSON 登记进来源表之后，写死的
    /// .dat 解析器会把它读成"截断的 .dat"，落进"保留现有条目"的告警分支——
    /// 被删掉的那份数据继续命中，比彻底丢掉这个 tag 更糟。
    /// Taking a shared tag over has to pick the parser by extension. Once JSON
    /// files are registered as sources, a hardcoded .dat parser reads one as a
    /// truncated .dat and lands in the "keep the current entries" warning, so
    /// the data that was just deleted goes on matching, which is worse than
    /// losing the tag outright.
    #[test]
    fn a_json_file_can_take_a_shared_tag_over_from_a_dat_file() {
        let dir = tempfile::tempdir().unwrap();
        let json = dir.path().join("a.json");
        let dat = dir.path().join("b.dat");
        std::fs::write(
            &json,
            r#"{"entries":[{"tag":"cn","domains":["domain:json.example"]}]}"#,
        )
        .unwrap();
        std::fs::write(
            &dat,
            build_dat(&[build_geosite("CN", &[build_domain(2, "baidu.com", &[])])]),
        )
        .unwrap();

        let mut manager = GeoSiteManager::new();
        manager.load_from_v2ray_file(&json).unwrap();
        manager.load_from_v2ray_file(&dat).unwrap();
        assert!(manager.matches("cn", "www.baidu.com"));

        // .dat 交出 cn，只剩 JSON 在提供 / the .dat drops cn, only the JSON provides it
        std::fs::write(&dat, build_dat(&[])).unwrap();
        manager.load_from_v2ray_file(&dat).unwrap();

        assert!(
            manager.matches("cn", "json.example"),
            "the JSON file's data must take the tag over"
        );
        assert!(
            !manager.matches("cn", "www.baidu.com"),
            "the entries the .dat just dropped must not survive"
        );
    }

    /// 两个 JSON 共享一个 tag 是更常见的布局，同样不能用 .dat 解析器去顶替。
    /// Two JSON files sharing a tag is the more common layout and must not go
    /// through the .dat parser either.
    #[test]
    fn a_json_file_can_take_a_shared_tag_over_from_another_json_file() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("a.json");
        let second = dir.path().join("b.json");
        std::fs::write(
            &first,
            r#"{"entries":[{"tag":"ads","domains":["domain:first.example"]}]}"#,
        )
        .unwrap();
        std::fs::write(
            &second,
            r#"{"entries":[{"tag":"ads","domains":["domain:second.example"]}]}"#,
        )
        .unwrap();

        let mut manager = GeoSiteManager::new();
        manager.load_from_v2ray_file(&first).unwrap();
        manager.load_from_v2ray_file(&second).unwrap();
        assert!(manager.matches("ads", "second.example"));

        std::fs::write(&second, r#"{"entries":[]}"#).unwrap();
        manager.load_from_v2ray_file(&second).unwrap();

        assert!(
            manager.matches("ads", "first.example"),
            "the remaining JSON file's data must take the tag over"
        );
        assert!(
            !manager.matches("ads", "second.example"),
            "the entries the other JSON just dropped must not survive"
        );
    }

    /// 一次删掉多个共享 tag 时，顶上来的数据必须逐个正确——分组重读不能把
    /// 某个 tag 漏掉或串到别的 tag 上。
    /// When several shared tags are dropped at once, every one of them must come
    /// back with the right data: grouping the re-read must not skip a tag or mix
    /// one tag's entries into another.
    #[test]
    fn dropping_several_shared_tags_reloads_each_of_them() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.dat");
        let b = dir.path().join("b.dat");
        std::fs::write(
            &a,
            build_dat(&[
                build_geosite("ADS", &[build_domain(2, "doubleclick.net", &[])]),
                build_geosite("TRACK", &[build_domain(2, "scorecard.net", &[])]),
            ]),
        )
        .unwrap();
        std::fs::write(
            &b,
            build_dat(&[
                build_geosite("ADS", &[build_domain(2, "ads.example", &[])]),
                build_geosite("TRACK", &[build_domain(2, "track.example", &[])]),
                build_geosite("ONLY-B", &[build_domain(2, "only-b.example", &[])]),
            ]),
        )
        .unwrap();

        let mut manager = GeoSiteManager::new();
        manager.load_from_dat_file(&a).unwrap();
        manager.load_from_dat_file(&b).unwrap();
        assert!(manager.matches("ads", "www.ads.example"));
        assert!(manager.matches("track", "www.track.example"));

        // b.dat 一次去掉两个共享 tag / both shared tags leave b.dat at once
        std::fs::write(
            &b,
            build_dat(&[build_geosite(
                "ONLY-B",
                &[build_domain(2, "only-b.example", &[])],
            )]),
        )
        .unwrap();
        manager.load_from_dat_file(&b).unwrap();

        assert!(
            manager.matches("ads", "www.doubleclick.net"),
            "ads must come back from a.dat"
        );
        assert!(
            manager.matches("track", "www.scorecard.net"),
            "track must come back from a.dat too"
        );
        assert!(!manager.matches("ads", "www.ads.example"));
        assert!(!manager.matches("track", "www.track.example"));
        assert!(manager.matches("only-b", "www.only-b.example"));
    }

    /// 截断的文件（写入中断）必须整份拒绝，而不是把读到的部分当成完整版本。
    /// A truncated file must be rejected outright rather than taken as complete.
    #[test]
    fn truncated_dat_is_rejected_instead_of_dropping_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_dat(
            &dir,
            &[
                build_geosite("CN", &[build_domain(2, "baidu.com", &[])]),
                build_geosite("ADS", &[build_domain(2, "doubleclick.net", &[])]),
            ],
        );
        let mut manager = GeoSiteManager::new();
        manager.load_from_dat_file(&path).unwrap();

        // 只写出前半段，模拟覆盖写到一半 / Write only the first half
        let full = std::fs::read(&path).unwrap();
        std::fs::write(&path, &full[..full.len() * 2 / 3]).unwrap();
        manager
            .load_from_dat_file(&path)
            .expect_err("a truncated file must be rejected");

        assert!(
            manager.matches("ads", "www.doubleclick.net"),
            "a rejected file must leave the previous data in place"
        );
        assert!(manager.matches("cn", "www.baidu.com"));
    }

    #[test]
    fn test_split_tag_attr() {
        assert_eq!(split_tag_attr("category-games"), ("category-games", None));
        assert_eq!(
            split_tag_attr("category-games@cn"),
            ("category-games", Some("cn"))
        );
        assert_eq!(
            split_tag_attr("category-games@!cn"),
            ("category-games", Some("!cn"))
        );
        // Edge: empty parts → no split
        assert_eq!(split_tag_attr("tag@"), ("tag@", None));
        assert_eq!(split_tag_attr("@cn"), ("@cn", None));
    }

    #[test]
    fn test_attr_filter_matches() {
        let cn = vec!["cn".to_string()];
        assert!(attr_filter_matches(&cn, "cn"));
        assert!(!attr_filter_matches(&cn, "!cn"));
        assert!(!attr_filter_matches(&[], "cn"));
        assert!(attr_filter_matches(&[], "!cn"));
        // case insensitive
        assert!(attr_filter_matches(&["CN".to_string()], "cn"));
    }

    #[test]
    fn test_parse_attribute_key() {
        // Attribute { key = "cn" }
        let attr = encode_str(1, "cn");
        assert_eq!(parse_attribute_key(&attr), Some("cn".to_string()));

        // Attribute with extra fields (bool_value)
        let mut attr = encode_str(1, "geolocation");
        attr.extend(encode_varint_field(2, 1)); // bool_value = true
        assert_eq!(parse_attribute_key(&attr), Some("geolocation".to_string()));

        // Empty message
        assert_eq!(parse_attribute_key(&[]), None);
    }

    #[test]
    fn test_geosite_attr_filter_end_to_end() {
        let domains = vec![
            build_domain(3, "example.com", &["cn"]), // Full match, has @cn
            build_domain(3, "other.com", &[]),       // Full match, no attrs
        ];
        let entry = build_geosite("TEST", &domains);
        let dat = build_dat(&[entry]);

        let dir = std::env::temp_dir();
        let path = dir.join("kixdns_test_attr.dat");
        std::fs::write(&path, &dat).unwrap();

        // @cn: only example.com
        let mut m1 = GeoSiteManager::new();
        m1.load_from_dat_file_selective(&path, &["test@cn".to_string()])
            .unwrap();
        assert!(m1.matches("test@cn", "example.com"));
        assert!(!m1.matches("test@cn", "other.com"));

        // no filter: both
        let mut m2 = GeoSiteManager::new();
        m2.load_from_dat_file_selective(&path, &["test".to_string()])
            .unwrap();
        assert!(m2.matches("test", "example.com"));
        assert!(m2.matches("test", "other.com"));

        // @!cn: only other.com
        let mut m3 = GeoSiteManager::new();
        m3.load_from_dat_file_selective(&path, &["test@!cn".to_string()])
            .unwrap();
        assert!(!m3.matches("test@!cn", "example.com"));
        assert!(m3.matches("test@!cn", "other.com"));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_geosite_attr_and_plain_same_base() {
        // Request both `test` and `test@cn` — both should load from same .dat entry
        let domains = vec![
            build_domain(3, "a.com", &["cn"]),
            build_domain(3, "b.com", &[]),
        ];
        let entry = build_geosite("DUAL", &domains);
        let dat = build_dat(&[entry]);

        let dir = std::env::temp_dir();
        let path = dir.join("kixdns_test_dual.dat");
        std::fs::write(&path, &dat).unwrap();

        let mut m = GeoSiteManager::new();
        let count = m
            .load_from_dat_file_selective(&path, &["dual".to_string(), "dual@cn".to_string()])
            .unwrap();
        assert_eq!(count, 2); // both loaded

        assert!(m.matches("dual", "a.com"));
        assert!(m.matches("dual", "b.com"));
        assert!(m.matches("dual@cn", "a.com"));
        assert!(!m.matches("dual@cn", "b.com"));

        let _ = std::fs::remove_file(&path);
    }

    const V2RAY_JSON_ENTRIES: &str = r#"{"entries":[{"tag":"t","domains":[
        "github.com", "domain:example.org", "full:exact.net", ".dotted.io",
        "Upper.Case", "keyword:kw", "keyword:UP", "regexp:^re\\.x$", "*.wild.dev", "*.Mixed.dev"
    ]}]}"#;

    fn assert_v2ray_json_entries(manager: &GeoSiteManager) {
        let cases = [
            ("github.com", true),
            ("www.github.com", true),
            ("WWW.GitHub.com", true),
            ("notgithub.com", false),
            ("example.org", true),
            ("a.example.org", true),
            ("notexample.org", false),
            ("exact.net", true),
            ("www.exact.net", false),
            ("dotted.io", true),
            ("a.dotted.io", true),
            ("notdotted.io", false),
            ("upper.case", true),
            ("a.upper.case", true),
            ("akwb.com", true),
            ("xupx.com", true),
            ("re.x", true),
            ("a.wild.dev", true),
            ("wild.dev", false),
            ("a.mixed.dev", true),
            ("unrelated.com", false),
        ];
        for (domain, expected) in cases {
            assert_eq!(manager.matches("t", domain), expected, "{domain}");
        }
    }

    /// JSON 条目按 V2Ray 的写法匹配：`domain:` 和不带前缀的值含子域名并按整段比较，`full:` 只匹配本身，
    /// 不区分大小写。字符串和配置文件（parse_json_file）两条加载路径都测。
    /// JSON entries follow V2Ray: `domain:` and unprefixed values take in subdomains by whole labels,
    /// `full:` the name only, ignoring case. Both the string loader and the configured-file path
    /// (parse_json_file) are checked.
    #[test]
    fn json_entries_follow_v2ray_and_match_whole_labels() {
        let mut from_string = GeoSiteManager::new();
        from_string
            .load_from_v2ray_string(V2RAY_JSON_ENTRIES)
            .unwrap();
        assert_v2ray_json_entries(&from_string);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("geosite.json");
        std::fs::write(&path, V2RAY_JSON_ENTRIES).unwrap();
        let mut from_file = GeoSiteManager::new();
        let parsed = GeoSiteManager::parse_json_file(&path).unwrap();
        from_file.apply_source(&path, parsed);
        assert_v2ray_json_entries(&from_file);
    }

    /// 前缀不认识、没有值或正则无效的条目跳过，其余照常加载；空值不会让整个分类匹配一切。
    /// Entries with an unknown prefix, no value or an invalid regex are skipped and the rest load;
    /// an empty value does not make the whole tag match everything.
    #[test]
    fn json_entries_that_cannot_match_are_skipped() {
        let mut manager = GeoSiteManager::new();
        manager
            .load_from_v2ray_string(
                r#"{"entries":[{"tag":"t","domains":[
                    "include:other", "ext:file:tag", "", "domain:", "full:",
                    "keyword:", "regexp:", "regexp:(", "ok.com"
                ]}]}"#,
            )
            .unwrap();
        assert_eq!(manager.get_tag_matchers("t").map(|m| m.len()), Some(1));
        assert!(manager.matches("t", "ok.com"));
        assert!(!manager.matches("t", "anything.example"));
    }

    /// .dat 里的根域名（V2Ray 的 `domain:`）同样按整段比较；空值匹配不到任何域名。
    /// Root domains in a .dat file (V2Ray's `domain:`) compare whole labels too; an empty value
    /// matches no domain.
    #[test]
    fn dat_root_domains_match_whole_labels() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_dat(
            &dir,
            &[
                build_geosite("t", &[build_domain(2, "github.com", &[])]),
                build_geosite("empty", &[build_domain(2, "", &[])]),
            ],
        );
        let mut manager = GeoSiteManager::new();
        manager.load_from_dat_file(&path).unwrap();
        assert!(manager.matches("t", "github.com"));
        assert!(manager.matches("t", "api.github.com"));
        assert!(!manager.matches("t", "notgithub.com"));
        assert!(!manager.matches("empty", "github.com"));
    }

    /// JSON 的分类名和 .dat 一样不区分大小写；原来写成大写的分类永远查不到。
    /// JSON tags ignore case as .dat tags do; a tag written in capitals used to be unreachable.
    #[test]
    fn json_tags_ignore_case() {
        let json = r#"{"entries":[{"tag":"Ads","domains":["ads.example"]}]}"#;
        let mut from_string = GeoSiteManager::new();
        from_string.load_from_v2ray_string(json).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("geosite.json");
        std::fs::write(&path, json).unwrap();
        let mut from_file = GeoSiteManager::new();
        let parsed = GeoSiteManager::parse_json_file(&path).unwrap();
        from_file.apply_source(&path, parsed);
        for manager in [&from_string, &from_file] {
            assert!(manager.matches("ads", "ads.example"));
            assert!(manager.matches("ADS", "ads.example"));
            assert!(manager.matches("Ads", "ads.example"));
        }
    }

    #[test]
    fn domain_matcher_suffix_compares_whole_labels_ignoring_case() {
        let suffix = DomainMatcher::Suffix("GitHub.com".to_string());
        assert!(suffix.matches("github.com"));
        assert!(suffix.matches("WWW.GITHUB.COM"));
        assert!(!suffix.matches("notgithub.com"));
        assert!(DomainMatcher::Suffix(".github.com".to_string()).matches("github.com"));
        assert!(!DomainMatcher::Suffix(String::new()).matches("github.com"));
        assert!(!DomainMatcher::Suffix(".".to_string()).matches("github.com"));
    }
}
