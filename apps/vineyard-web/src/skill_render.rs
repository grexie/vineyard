//! Markdown-to-HTML renderer & content negotiation for Vineyard Agent Skills.
//!
//! - Agents / CLI (`curl`, `Accept: text/markdown`, `Accept: */*`, or `?raw=1`) receive raw
//!   canonical Markdown (`text/markdown; charset=utf-8`).
//! - Human browser viewers (`Accept: text/html`) receive a clean, styled HTML document with
//!   raw-view and copy buttons.

use crate::send_bytes;
use serde_json::json;
use std::fs::File;
use std::io::Read;
use wasi::http::types::{Fields, ResponseOutparam};

/// Load canonical `SKILL.md` from the embedded read-only `/public` VFS.
pub fn load_skill_markdown() -> Option<String> {
    let mut f = File::open("/public/SKILL.md").ok()?;
    let mut s = String::new();
    f.read_to_string(&mut s).ok()?;
    Some(s)
}

/// Serve `/.well-known/skills/index.json` machine-readable Agent Skills discovery manifest.
pub fn serve_skills_index(response_out: ResponseOutparam, origin: &str) {
    let body = serde_json::to_vec_pretty(&json!({
        "schema_version": "1.0",
        "provider": "Grexie Vineyard",
        "mcp_endpoint": format!("{origin}/mcp"),
        "skills": [
            {
                "name": "vineyard",
                "description": "Search the web privately through the decentralised Vineyard P2P DHT and your Passkey-linked self-hosted vineyardd node via MCP.",
                "url": format!("{origin}/.well-known/skills/vineyard/SKILL.md"),
                "markdown_url": format!("{origin}/SKILL.md?raw=1"),
                "html_url": format!("{origin}/SKILL.md"),
                "aliases": [
                    format!("{origin}/SKILL.md"),
                    format!("{origin}/skill/SKILL.md"),
                    format!("{origin}/skills/vineyard/SKILL.md"),
                    format!("{origin}/.well-known/agent-skills/vineyard/SKILL.md"),
                ]
            }
        ]
    }))
    .unwrap_or_else(|_| b"{}".to_vec());

    let headers = Fields::new();
    let _ = headers.set(
        &"content-type".to_string(),
        &[b"application/json; charset=utf-8".to_vec()],
    );
    let _ = headers.set(&"cache-control".to_string(), &[b"no-cache".to_vec()]);
    let _ = headers.set(&"access-control-allow-origin".to_string(), &[b"*".to_vec()]);
    send_bytes(response_out, 200, headers, &body);
}

/// Serve `SKILL.md` as raw Markdown for agents/CLI or rendered HTML for browsers.
pub fn serve_skill(
    response_out: ResponseOutparam,
    accept_hdr: Option<&str>,
    query_str: &str,
    origin: &str,
) {
    let Some(md) = load_skill_markdown() else {
        let headers = Fields::new();
        let _ = headers.set(&"content-type".to_string(), &[b"text/plain".to_vec()]);
        send_bytes(response_out, 404, headers, b"SKILL.md not found");
        return;
    };

    let force_raw = query_str.contains("raw=1")
        || query_str.contains("format=md")
        || query_str.contains("format=markdown");
    let force_html = query_str.contains("format=html");
    let prefers_html = !force_raw
        && (force_html
            || accept_hdr
                .map(|a| a.to_ascii_lowercase().contains("text/html"))
                .unwrap_or(false));

    if !prefers_html {
        let headers = Fields::new();
        let _ = headers.set(
            &"content-type".to_string(),
            &[b"text/markdown; charset=utf-8".to_vec()],
        );
        let _ = headers.set(&"cache-control".to_string(), &[b"no-cache".to_vec()]);
        let _ = headers.set(&"access-control-allow-origin".to_string(), &[b"*".to_vec()]);
        let _ = headers.set(&"vary".to_string(), &[b"Accept".to_vec()]);
        send_bytes(response_out, 200, headers, md.as_bytes());
        return;
    }

    let html = render_skill_html(&md, origin);
    let headers = Fields::new();
    let _ = headers.set(
        &"content-type".to_string(),
        &[b"text/html; charset=utf-8".to_vec()],
    );
    let _ = headers.set(&"cache-control".to_string(), &[b"no-cache".to_vec()]);
    let _ = headers.set(&"vary".to_string(), &[b"Accept".to_vec()]);
    send_bytes(response_out, 200, headers, html.as_bytes());
}

fn render_skill_html(md: &str, origin: &str) -> String {
    let origin_escaped = escape_html(origin);
    let (frontmatter, body_md) = split_frontmatter(md);
    let body_html = markdown_to_html(body_md);
    let meta_badge = if frontmatter.is_empty() {
        String::new()
    } else {
        format!(
            "<div class=\"fm-bar\"><span>Agent Skill · <code>vineyard</code></span><span>MCP: <code>{}/mcp</code></span></div>",
            escape_html(origin)
        )
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Vineyard — Agent Skill (SKILL.md)</title>
  <meta name="description" content="Connect AI agents to Vineyard via Passkey OAuth 2.1 + Streamable HTTP MCP and WebSocket search." />
  <meta property="og:type" content="article" />
  <meta property="og:site_name" content="Vineyard" />
  <meta property="og:title" content="Vineyard — Agent Skill &amp; MCP Server" />
  <meta property="og:description" content="Connect AI agents to Vineyard via Passkey OAuth 2.1, Streamable HTTP MCP, and live WebSocket search." />
  <meta property="og:url" content="{origin_escaped}/SKILL.md" />
  <meta property="og:image" content="{origin_escaped}/og-image.png" />
  <meta property="og:image:type" content="image/png" />
  <meta property="og:image:width" content="1200" />
  <meta property="og:image:height" content="630" />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:title" content="Vineyard — Agent Skill &amp; MCP Server" />
  <meta name="twitter:description" content="Connect AI agents to Vineyard via Passkey OAuth 2.1, Streamable HTTP MCP, and live WebSocket search." />
  <meta name="twitter:image" content="{origin_escaped}/og-image.png" />
  <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
  <style>
    :root {{
      --bg: #ffffff; --surface: #f7f7f9; --border: rgba(15,23,42,0.1);
      --text: #111827; --muted: #5f6368; --accent: #6d28d9;
    }}
    @media (prefers-color-scheme: dark) {{
      :root {{
        --bg: #111114; --surface: #1a1a20; --border: rgba(255,255,255,0.1);
        --text: #f3f4f6; --muted: #9ca3af; --accent: #a78bfa;
      }}
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; background: var(--bg); color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", system-ui, sans-serif;
      line-height: 1.65; -webkit-font-smoothing: antialiased;
    }}
    header {{
      position: sticky; top: 0; backdrop-filter: blur(12px);
      background: color-mix(in srgb, var(--bg) 88%, transparent);
      border-bottom: 1px solid var(--border);
    }}
    .nav {{
      max-width: 820px; margin: 0 auto; padding: 0.8rem 1.25rem;
      display: flex; align-items: center; justify-content: space-between; gap: 1rem;
    }}
    .brand {{
      display: inline-flex; align-items: center; gap: 0.5rem;
      text-decoration: none; color: var(--text); font-weight: 650;
    }}
    .nav-links {{ display: flex; align-items: center; gap: 0.6rem; font-size: 0.84rem; }}
    .pill {{
      text-decoration: none; color: var(--text); background: var(--surface);
      border: 1px solid var(--border); border-radius: 999px;
      padding: 0.35rem 0.8rem; font-weight: 500;
    }}
    .pill:hover {{ border-color: var(--accent); color: var(--accent); }}
    main {{ max-width: 820px; margin: 0 auto; padding: 2rem 1.25rem 4.5rem; }}
    .fm-bar {{
      display: flex; flex-wrap: wrap; justify-content: space-between; gap: 0.5rem;
      padding: 0.6rem 0.9rem; border-radius: 10px; background: var(--surface);
      border: 1px solid var(--border); font-size: 0.82rem; color: var(--muted);
      margin-bottom: 1.5rem;
    }}
    h1 {{ font-size: 2rem; letter-spacing: -0.03em; margin: 0.2rem 0 0.9rem; }}
    h2 {{ font-size: 1.32rem; letter-spacing: -0.02em; margin: 2.1rem 0 0.75rem; border-bottom: 1px solid var(--border); padding-bottom: 0.35rem; }}
    h3 {{ font-size: 1.05rem; margin: 1.4rem 0 0.5rem; }}
    p {{ margin: 0.65rem 0; }}
    a {{ color: var(--accent); text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    code {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      background: var(--surface); padding: 0.12rem 0.36rem; border-radius: 5px; font-size: 0.87em;
    }}
    pre {{
      background: var(--surface); border: 1px solid var(--border);
      border-radius: 11px; padding: 0.95rem 1.05rem; overflow-x: auto; line-height: 1.5;
    }}
    pre code {{ background: transparent; padding: 0; font-size: 0.84rem; }}
    ul, ol {{ padding-left: 1.4rem; margin: 0.6rem 0; }}
    li {{ margin: 0.35rem 0; }}
    hr {{ border: none; border-top: 1px solid var(--border); margin: 1.8rem 0; }}
    table {{ width: 100%; border-collapse: collapse; margin: 1rem 0; font-size: 0.9rem; }}
    th, td {{ text-align: left; padding: 0.6rem 0.75rem; border-bottom: 1px solid var(--border); vertical-align: top; }}
    th {{ background: var(--surface); font-weight: 600; }}
  </style>
</head>
<body>
  <header>
    <div class="nav">
      <a class="brand" href="/">
        <img src="/favicon.svg" alt="" width="24" height="24" />
        <span>Vineyard</span>
      </a>
      <div class="nav-links">
        <a class="pill" href="/SKILL.md?raw=1">Raw Markdown</a>
        <a class="pill" href="/.well-known/skills/index.json">skills/index.json</a>
        <a class="pill" href="/">Search</a>
      </div>
    </div>
  </header>
  <main>
    {meta_badge}
    {body_html}
  </main>
</body>
</html>"#
    )
}

fn split_frontmatter(md: &str) -> (&str, &str) {
    if let Some(rest) = md.strip_prefix("---\n") {
        if let Some(end) = rest.find("\n---\n") {
            return (&rest[..end], &rest[end + 5..]);
        }
    }
    ("", md)
}

fn markdown_to_html(md: &str) -> String {
    let mut html = String::with_capacity(md.len() * 2);
    let lines: Vec<&str> = md.lines().collect();
    let mut i = 0usize;

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();

        // Fenced code block
        if trimmed.starts_with("```") {
            let lang = trimmed.trim_start_matches('`').trim();
            i += 1;
            let mut code = String::new();
            while i < lines.len() && !lines[i].trim().starts_with("```") {
                code.push_str(lines[i]);
                code.push('\n');
                i += 1;
            }
            if i < lines.len() {
                i += 1;
            }
            html.push_str("<pre><code");
            if !lang.is_empty() {
                html.push_str(&format!(" class=\"language-{}\"", escape_html(lang)));
            }
            html.push('>');
            html.push_str(&escape_html(&code));
            html.push_str("</code></pre>\n");
            continue;
        }

        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        if trimmed == "---" || trimmed == "***" {
            html.push_str("<hr />\n");
            i += 1;
            continue;
        }

        // Headings
        if let Some(h) = trimmed.strip_prefix("### ") {
            html.push_str(&format!("<h3>{}</h3>\n", inline_md(h)));
            i += 1;
            continue;
        }
        if let Some(h) = trimmed.strip_prefix("## ") {
            html.push_str(&format!("<h2>{}</h2>\n", inline_md(h)));
            i += 1;
            continue;
        }
        if let Some(h) = trimmed.strip_prefix("# ") {
            html.push_str(&format!("<h1>{}</h1>\n", inline_md(h)));
            i += 1;
            continue;
        }

        // GFM table
        if trimmed.starts_with('|')
            && i + 1 < lines.len()
            && lines[i + 1].trim().starts_with('|')
            && lines[i + 1].contains("---")
        {
            let headers = parse_table_cells(trimmed);
            i += 2;
            html.push_str("<table><thead><tr>");
            for h in headers {
                html.push_str(&format!("<th>{}</th>", inline_md(h)));
            }
            html.push_str("</tr></thead><tbody>");
            while i < lines.len() && lines[i].trim().starts_with('|') {
                let cells = parse_table_cells(lines[i].trim());
                html.push_str("<tr>");
                for c in cells {
                    html.push_str(&format!("<td>{}</td>", inline_md(c)));
                }
                html.push_str("</tr>");
                i += 1;
            }
            html.push_str("</tbody></table>\n");
            continue;
        }

        // Unordered list
        if trimmed.starts_with("- ") || trimmed.starts_with("* ") {
            html.push_str("<ul>");
            while i < lines.len() {
                let t = lines[i].trim();
                if let Some(item) = t.strip_prefix("- ").or_else(|| t.strip_prefix("* ")) {
                    html.push_str(&format!("<li>{}</li>", inline_md(item)));
                    i += 1;
                } else {
                    break;
                }
            }
            html.push_str("</ul>\n");
            continue;
        }

        // Ordered list
        if is_ordered_item(trimmed).is_some() {
            html.push_str("<ol>");
            while i < lines.len() {
                if let Some(item) = is_ordered_item(lines[i].trim()) {
                    html.push_str(&format!("<li>{}</li>", inline_md(item)));
                    i += 1;
                } else {
                    break;
                }
            }
            html.push_str("</ol>\n");
            continue;
        }

        // Paragraph
        let mut para = Vec::new();
        while i < lines.len() {
            let t = lines[i].trim();
            if t.is_empty()
                || t.starts_with('#')
                || t.starts_with("```")
                || t.starts_with("- ")
                || t.starts_with("* ")
                || t.starts_with('|')
                || t == "---"
                || is_ordered_item(t).is_some()
            {
                break;
            }
            para.push(t);
            i += 1;
        }
        html.push_str(&format!("<p>{}</p>\n", inline_md(&para.join(" "))));
    }
    html
}

fn parse_table_cells(row: &str) -> Vec<&str> {
    row.trim_matches('|').split('|').map(str::trim).collect()
}

fn is_ordered_item(s: &str) -> Option<&str> {
    let dot = s.find(". ")?;
    if dot > 0 && dot <= 3 && s[..dot].chars().all(|c| c.is_ascii_digit()) {
        Some(&s[dot + 2..])
    } else {
        None
    }
}

fn inline_md(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        // Inline code `...`
        if chars[i] == '`' {
            if let Some(end) = chars[i + 1..].iter().position(|&c| c == '`') {
                let code: String = chars[i + 1..i + 1 + end].iter().collect();
                out.push_str("<code>");
                out.push_str(&escape_html(&code));
                out.push_str("</code>");
                i += end + 2;
                continue;
            }
        }
        // Bold **...**
        if i + 1 < chars.len() && chars[i] == '*' && chars[i + 1] == '*' {
            if let Some(end) = find_double_char(&chars, i + 2, '*') {
                let inner: String = chars[i + 2..end].iter().collect();
                out.push_str("<strong>");
                out.push_str(&inline_md(&inner));
                out.push_str("</strong>");
                i = end + 2;
                continue;
            }
        }
        // Italic *...*
        if chars[i] == '*' {
            if let Some(end) = chars[i + 1..].iter().position(|&c| c == '*') {
                let inner: String = chars[i + 1..i + 1 + end].iter().collect();
                out.push_str("<em>");
                out.push_str(&inline_md(&inner));
                out.push_str("</em>");
                i += end + 2;
                continue;
            }
        }
        // Markdown link [label](url)
        if chars[i] == '[' {
            if let Some(close_b) = chars[i + 1..].iter().position(|&c| c == ']') {
                let after = i + 1 + close_b + 1;
                if after < chars.len() && chars[after] == '(' {
                    if let Some(close_p) = chars[after + 1..].iter().position(|&c| c == ')') {
                        let label: String = chars[i + 1..i + 1 + close_b].iter().collect();
                        let url: String = chars[after + 1..after + 1 + close_p].iter().collect();
                        if url.starts_with("https://")
                            || url.starts_with("http://")
                            || url.starts_with('/')
                        {
                            out.push_str(&format!(
                                "<a href=\"{}\">{}</a>",
                                escape_html(&url),
                                inline_md(&label)
                            ));
                            i = after + 1 + close_p + 1;
                            continue;
                        }
                    }
                }
            }
        }
        match chars[i] {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
        i += 1;
    }
    out
}

fn find_double_char(chars: &[char], start: usize, target: char) -> Option<usize> {
    let mut i = start;
    while i + 1 < chars.len() {
        if chars[i] == target && chars[i + 1] == target {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
