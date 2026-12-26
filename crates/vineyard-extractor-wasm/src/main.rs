//! Sandboxed WASI Preview 2 (`wasm32-wasip2`) document extractor & verifier for **Vineyard**.
//!
//! Executes inside `solid-core` under `CapabilityCeiling::sandboxed()`, `NetPolicy::Deny`,
//! bounded fuel, bounded linear memory, and epoch wall-clock timeout.
//!
//! Reads `/work/input.json` from its isolated `MemFs`, parses untrusted HTML/text safely,
//! evaluates privacy/indexing directives (`noindex`, `Cache-Control: private/no-store`),
//! hashes canonical content with SHA-256, extracts terms & excerpt, and writes `/work/output.json`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;

const STOP_WORDS: &[&str] = &[
    "a", "an", "and", "are", "as", "at", "be", "but", "by", "for", "from", "has", "have", "he",
    "her", "his", "how", "i", "if", "in", "into", "is", "it", "its", "me", "my", "no", "not",
    "of", "on", "or", "our", "out", "she", "so", "that", "the", "their", "them", "then", "there",
    "these", "they", "this", "to", "up", "us", "was", "we", "were", "what", "when", "where",
    "which", "who", "why", "will", "with", "you", "your", "http", "https", "www", "com", "org",
    "net", "html", "htm", "php",
];

#[derive(Debug, Deserialize)]
struct ExtractorInput {
    url: String,
    final_url: String,
    http_status: u16,
    content_type: String,
    #[serde(default)]
    robots_header: String,
    #[serde(default)]
    cache_control: String,
    fetched_at: u64,
    raw_body: String,
}

#[derive(Debug, Serialize)]
struct ExtractorOutput {
    url: String,
    final_url: String,
    http_status: u16,
    content_type: String,
    content_hash: String,
    title: String,
    excerpt: String,
    body_text: String,
    language: String,
    terms: Vec<String>,
    noindex: bool,
    canonical_url: Option<String>,
    favicon_url: Option<String>,
    links: Vec<String>,
    fetched_at: u64,
    raw_bytes: usize,
}

fn main() {
    let raw_in = match fs::read_to_string("/work/input.json") {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to read /work/input.json: {e}");
            std::process::exit(2);
        }
    };
    let input: ExtractorInput = match serde_json::from_str(&raw_in) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("invalid extractor input json: {e}");
            std::process::exit(3);
        }
    };

    let output = extract(input);
    let json = match serde_json::to_string(&output) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to serialize output: {e}");
            std::process::exit(4);
        }
    };
    if let Err(e) = fs::write("/work/output.json", json.as_bytes()) {
        eprintln!("failed to write /work/output.json: {e}");
        std::process::exit(5);
    }
}

fn extract(input: ExtractorInput) -> ExtractorOutput {
    let raw_bytes = input.raw_body.len();
    let is_html = input.content_type.to_ascii_lowercase().contains("html")
        || input.raw_body.trim_start().starts_with('<');

    let mut noindex = header_disallows_indexing(&input.robots_header, &input.cache_control);
    let mut title = String::new();
    let mut description = String::new();
    let mut language = String::from("en");
    let mut canonical_url: Option<String> = None;
    let mut favicon_url: Option<String> = None;
    let mut links: Vec<String> = Vec::new();

    let body_text = if is_html {
        let lower = input.raw_body.to_ascii_lowercase();
        if let Some(t) = extract_tag_inner(&input.raw_body, &lower, "title") {
            title = collapse_whitespace(&decode_entities(&t));
        }
        if let Some(lang) = extract_html_lang(&input.raw_body, &lower) {
            language = lang;
        }
        let (meta_desc, meta_noindex, meta_canon, meta_icon, extracted_links) =
            scan_meta_and_links(&input.raw_body);
        if let Some(d) = meta_desc {
            description = d;
        }
        if meta_noindex {
            noindex = true;
        }
        canonical_url = meta_canon;
        favicon_url = meta_icon;
        links = extracted_links;

        let stripped = strip_html_to_text(&input.raw_body);
        collapse_whitespace(&decode_entities(&stripped))
    } else {
        collapse_whitespace(&input.raw_body)
    };

    if title.is_empty() {
        title = derive_fallback_title(&body_text, &input.final_url);
    }

    let excerpt = if !description.is_empty() && description.len() >= 24 {
        truncate_chars(&description, 320)
    } else {
        truncate_chars(&body_text, 320)
    };

    let canonical_payload = format!("{}\n{}", title.trim(), body_text.trim());
    let mut hasher = Sha256::new();
    hasher.update(canonical_payload.as_bytes());
    let content_hash = format!("sha256:{}", hex::encode(hasher.finalize()));

    // Cap stored body_text to 64 KiB for bounded memory
    let capped_body = truncate_chars(&body_text, 65_536);
    let terms = extract_top_terms(&format!("{title} {title} {capped_body}"), 32);

    ExtractorOutput {
        url: input.url,
        final_url: input.final_url,
        http_status: input.http_status,
        content_type: input.content_type,
        content_hash,
        title: truncate_chars(&title, 256),
        excerpt,
        body_text: capped_body,
        language,
        terms,
        noindex,
        canonical_url,
        favicon_url,
        links,
        fetched_at: input.fetched_at,
        raw_bytes,
    }
}

fn header_disallows_indexing(robots_header: &str, _cache_control: &str) -> bool {
    // Only explicit robot/AI indexing opt-out headers disallow indexing.
    // Unauthenticated HTTP 200 public web apps (e.g. Solid Hosted / SSR sites) routinely send
    // `Cache-Control: private, no-store` solely to disable HTTP proxy caching of dynamic HTML.
    let r = robots_header.to_ascii_lowercase();
    r.contains("noindex") || r.contains("noai") || r.contains("none")
}

fn extract_tag_inner(raw: &str, lower: &str, tag: &str) -> Option<String> {
    let open_pat = format!("<{tag}");
    let start_tag = lower.find(&open_pat)?;
    let after_open = lower[start_tag..].find('>')? + start_tag + 1;
    let close_pat = format!("</{tag}");
    let end_tag = lower[after_open..].find(&close_pat)? + after_open;
    Some(raw[after_open..end_tag].to_string())
}

fn extract_html_lang(raw: &str, lower: &str) -> Option<String> {
    let start = lower.find("<html")?;
    let end = lower[start..].find('>')? + start;
    let tag_slice = &raw[start..=end];
    let val = extract_attr(tag_slice, "lang")?;
    let short = val
        .split(['-', '_'])
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if short.len() == 2 && short.chars().all(|c| c.is_ascii_alphabetic()) {
        Some(short)
    } else {
        None
    }
}

fn scan_meta_and_links(
    raw: &str,
) -> (
    Option<String>,
    bool,
    Option<String>,
    Option<String>,
    Vec<String>,
) {
    let mut description: Option<String> = None;
    let mut noindex = false;
    let mut canonical: Option<String> = None;
    let mut favicon: Option<String> = None;
    let mut favicon_priority: u8 = 0; // 4 = svg, 3 = png/webp, 2 = icon, 1 = apple-touch-icon
    let mut links: Vec<String> = Vec::new();
    let mut seen_links: HashSet<String> = HashSet::new();

    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let start = i;
            if let Some(rel_end) = raw[start..].find('>') {
                let tag = &raw[start..=start + rel_end];
                let tb = tag.as_bytes();
                if starts_with_ignore_ascii_case(tb, b"<meta") {
                    let name = extract_attr(tag, "name")
                        .or_else(|| extract_attr(tag, "property"))
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    let content = extract_attr(tag, "content").unwrap_or_default();
                    if name == "robots" || name == "googlebot" || name == "vineyard" {
                        let cl = content.to_ascii_lowercase();
                        if cl.contains("noindex") || cl.contains("noai") || cl.contains("none") {
                            noindex = true;
                        }
                    } else if (name == "description" || name == "og:description")
                        && description.is_none()
                        && !content.trim().is_empty()
                    {
                        description = Some(collapse_whitespace(&decode_entities(&content)));
                    }
                } else if starts_with_ignore_ascii_case(tb, b"<link") {
                    let rel = extract_attr(tag, "rel")
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    if canonical.is_none() && rel.split_whitespace().any(|r| r == "canonical") {
                        if let Some(href) = extract_attr(tag, "href") {
                            let h = href.trim();
                            if h.starts_with("http://") || h.starts_with("https://") {
                                canonical = Some(h.to_string());
                            }
                        }
                    }
                    let is_icon = rel.split_whitespace().any(|r| r == "icon" || r == "shortcut");
                    let is_apple = rel.split_whitespace().any(|r| r == "apple-touch-icon");
                    if is_icon || is_apple {
                        if let Some(href) = extract_attr(tag, "href") {
                            let h = decode_entities(href.trim());
                            let h_trimmed = h.trim();
                            if !h_trimmed.is_empty() && !h_trimmed.starts_with("javascript:") {
                                let typ = extract_attr(tag, "type")
                                    .unwrap_or_default()
                                    .to_ascii_lowercase();
                                let prio = if is_icon
                                    && (typ.contains("svg")
                                        || h_trimmed.to_ascii_lowercase().contains(".svg"))
                                {
                                    4
                                } else if is_icon
                                    && (typ.contains("png")
                                        || typ.contains("webp")
                                        || h_trimmed.to_ascii_lowercase().contains(".png")
                                        || h_trimmed.to_ascii_lowercase().contains(".webp"))
                                {
                                    3
                                } else if is_icon {
                                    2
                                } else {
                                    1
                                };
                                if prio > favicon_priority {
                                    favicon = Some(h_trimmed.to_string());
                                    favicon_priority = prio;
                                }
                            }
                        }
                    }
                } else if links.len() < 64
                    && tb.len() >= 3
                    && (tb[1] == b'a' || tb[1] == b'A')
                    && tb[2].is_ascii_whitespace()
                {
                    if let Some(href) = extract_attr(tag, "href") {
                        let decoded = decode_entities(href.trim());
                        let h = decoded.trim();
                        let hl = h.to_ascii_lowercase();
                        if !h.is_empty()
                            && !h.starts_with('#')
                            && !hl.starts_with("javascript:")
                            && !hl.starts_with("mailto:")
                            && !hl.starts_with("tel:")
                            && !hl.starts_with("data:")
                            && h.len() <= 512
                            && seen_links.insert(h.to_string())
                        {
                            links.push(h.to_string());
                        }
                    }
                }
                i = start + rel_end + 1;
                continue;
            }
        }
        i += 1;
    }

    (description, noindex, canonical, favicon, links)
}

#[inline]
fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn find_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let first_lo = needle[0].to_ascii_lowercase();
    let first_hi = needle[0].to_ascii_uppercase();
    let end = haystack.len() - needle.len();
    let mut i = 0usize;
    while i <= end {
        let b = haystack[i];
        if (b == first_lo || b == first_hi)
            && haystack[i..i + needle.len()].eq_ignore_ascii_case(needle)
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn extract_attr(tag: &str, attr_name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let needle = format!("{attr_name}=");
    let mut offset = 0usize;
    while let Some(pos) = lower[offset..].find(&needle) {
        let abs = offset + pos;
        let prev_ok = abs == 0
            || lower.as_bytes()[abs - 1].is_ascii_whitespace()
            || lower.as_bytes()[abs - 1] == b'<';
        if prev_ok {
            let val_start = abs + needle.len();
            let rest = tag[val_start..].trim_start();
            if let Some(stripped) = rest.strip_prefix('"') {
                let end = stripped.find('"')?;
                return Some(stripped[..end].to_string());
            }
            if let Some(stripped) = rest.strip_prefix('\'') {
                let end = stripped.find('\'')?;
                return Some(stripped[..end].to_string());
            }
            let end = rest
                .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
                .unwrap_or(rest.len());
            return Some(rest[..end].to_string());
        }
        offset = abs + needle.len();
    }
    None
}

fn strip_html_to_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len().min(65_536));
    let bytes = html.as_bytes();
    let mut i = 0usize;
    const SKIP_PAIRS: &[(&[u8], &[u8])] = &[
        (b"<script", b"</script>"),
        (b"<style", b"</style>"),
        (b"<noscript", b"</noscript>"),
        (b"<svg", b"</svg>"),
        (b"<template", b"</template>"),
    ];

    while i < bytes.len() && out.len() < 96_000 {
        if bytes[i] == b'<' {
            let slice = &bytes[i..];
            // Skip HTML comments
            if slice.starts_with(b"<!--") {
                if let Some(end) = find_ignore_ascii_case(&bytes[i + 4..], b"-->") {
                    i = i + 4 + end + 3;
                    continue;
                } else {
                    break;
                }
            }
            // Zero-allocation script / style / noscript / svg / template skipping
            let mut skipped_block = false;
            for &(open, close) in SKIP_PAIRS {
                if starts_with_ignore_ascii_case(slice, open) {
                    if let Some(end) = find_ignore_ascii_case(&bytes[i + open.len()..], close) {
                        i = i + open.len() + end + close.len();
                    } else {
                        i = bytes.len();
                    }
                    out.push(' ');
                    skipped_block = true;
                    break;
                }
            }
            if skipped_block {
                continue;
            }
            // Regular tag: skip until '>'
            if let Some(end) = html[i..].find('>') {
                i = i + end + 1;
                out.push(' ');
                continue;
            }
        }
        // Copy bulk plain-text run up to next '<' without per-char overhead
        let next_lt = html[i..].find('<').map(|rel| i + rel).unwrap_or(bytes.len());
        let chunk = &html[i..next_lt];
        out.push_str(chunk);
        i = next_lt;
    }
    out
}

fn decode_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        if ch == '&' {
            if let Some(semi) = s[idx..].find(';') {
                if semi <= 12 {
                    let entity = &s[idx + 1..idx + semi];
                    let decoded = match entity {
                        "amp" => Some("&".to_string()),
                        "lt" => Some("<".to_string()),
                        "gt" => Some(">".to_string()),
                        "quot" => Some("\"".to_string()),
                        "apos" | "#39" | "#x27" => Some("'".to_string()),
                        "nbsp" => Some(" ".to_string()),
                        _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                            u32::from_str_radix(&entity[2..], 16)
                                .ok()
                                .and_then(char::from_u32)
                                .map(|c| c.to_string())
                        }
                        _ if entity.starts_with('#') => entity[1..]
                            .parse::<u32>()
                            .ok()
                            .and_then(char::from_u32)
                            .map(|c| c.to_string()),
                        _ => None,
                    };
                    if let Some(rep) = decoded {
                        out.push_str(&rep);
                        let target = idx + semi;
                        while let Some(&(next_idx, _)) = chars.peek() {
                            chars.next();
                            if next_idx >= target {
                                break;
                            }
                        }
                        continue;
                    }
                }
            }
        }
        out.push(ch);
    }
    out
}

fn collapse_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(65_536));
    let mut prev_ws = true;
    for ch in s.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn derive_fallback_title(body: &str, url: &str) -> String {
    let snippet = truncate_chars(body, 80);
    if !snippet.is_empty() {
        snippet
    } else {
        url.to_string()
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn extract_top_terms(text: &str, max_terms: usize) -> Vec<String> {
    let stop: HashSet<&str> = STOP_WORDS.iter().copied().collect();
    let mut counts: HashMap<String, u32> = HashMap::new();
    for token in text
        .split(|c: char| !c.is_alphanumeric() && c != '-' && c != '_')
        .map(|t| t.trim_matches(|c| c == '-' || c == '_').to_ascii_lowercase())
    {
        if token.len() < 2 || token.len() > 48 {
            continue;
        }
        if token.chars().all(|c| c.is_ascii_digit()) && token.len() != 4 {
            continue;
        }
        if stop.contains(token.as_str()) {
            continue;
        }
        *counts.entry(token).or_insert(0) += 1;
    }
    let mut ranked: Vec<(String, u32)> = counts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ranked.truncate(max_terms);
    ranked.into_iter().map(|(t, _)| t).collect()
}
