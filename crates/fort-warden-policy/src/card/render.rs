//! `render_text`: the text layout of design/16 §3.1's example. The text groups lines that are
//! identical for every tool of a server; the card itself never groups.

use fort_core::policy_ir::Outcome;

use super::phrase;
use super::{AgentCard, EgressCard, OutcomeLine, ServerCard, ToolCard};

/// The outcome label column's width.
const LABEL: usize = 16;
/// Where an outcome line's text, and its continuation lines, start.
const TEXT_COLUMN: usize = 4 + LABEL;
/// Between an outcome line's conditions and its rule, when both fit on one line.
const RULE_GAP: usize = 3;

/// The card as text, `width` columns wide (clamped to 80–200; 100 is the default the API
/// uses). Pure: the same card and width give the same text.
pub fn render_text(card: &AgentCard, width: u16) -> String {
    let mut out = Out {
        lines: Vec::new(),
        width: usize::from(width.clamp(80, 200)),
    };
    out.wrap(0, 2, &phrase::agent_heading(&card.agent));
    if !card.description.is_empty() {
        out.line(2, &card.description);
    }
    out.wrap(0, 2, &phrase::generated(&card.bundle_hash, &card.ir_hash));
    out.wrap(0, 2, phrase::DEFAULT_LINE);
    out.blank();
    out.wrap(0, 2, phrase::MODEL_PROVIDERS);
    let providers: Vec<&str> = card.providers.iter().map(AsRef::as_ref).collect();
    out.list(2, &providers);
    out.blank();
    if card.servers.is_empty() {
        out.wrap(0, 2, phrase::TOOLS);
        out.wrap(2, 4, phrase::NO_TOOL_SERVERS);
        out.blank();
    }
    for s in &card.servers {
        server(&mut out, s);
        out.blank();
    }
    network(&mut out, card);
    out.blank();
    out.wrap(0, 2, phrase::CLOSING);
    let mut text = String::new();
    for l in &out.lines {
        text.push_str(l.trim_end());
        text.push('\n');
    }
    text
}

/// The text being built.
struct Out {
    lines: Vec<String>,
    width: usize,
}

impl Out {
    fn blank(&mut self) {
        self.lines.push(String::new());
    }

    /// The one place a line is added; [`phrase::shown`] escapes whatever policy text it holds.
    fn push(&mut self, line: &str) {
        self.lines.push(phrase::shown(line).into_owned());
    }

    /// Free policy text (a description, a summary) at column `indent` on one line, never
    /// wrapped: a wrapped line could start with any word of it and look like a card line.
    fn line(&mut self, indent: usize, text: &str) {
        self.push(&format!("{}{text}", " ".repeat(indent)));
    }

    /// `text` at column `first`, wrapped at word boundaries onto lines at column `cont`.
    fn wrap(&mut self, first: usize, cont: usize, text: &str) {
        self.wrap_after(" ".repeat(first), cont, text);
    }

    /// `text` after `head`, wrapped at word boundaries onto lines at column `cont`. A word
    /// longer than a whole line stays whole, and a JSON-quoted value is one word, so a value's
    /// own text never starts a line.
    fn wrap_after(&mut self, head: String, cont: usize, text: &str) {
        let mut line = head;
        let mut fresh = true;
        for word in words(&phrase::shown(text)) {
            let used = line.chars().count();
            if !fresh && used + 1 + word.chars().count() > self.width {
                let done = std::mem::replace(&mut line, " ".repeat(cont));
                self.push(&done);
                fresh = true;
            }
            if !fresh {
                line.push(' ');
            }
            line.push_str(&word);
            fresh = false;
        }
        self.push(&line);
    }

    /// Comma-separated names at column `indent`, or [`phrase::NONE`].
    fn list(&mut self, indent: usize, items: &[&str]) {
        if items.is_empty() {
            self.wrap(indent, indent + 2, phrase::NONE);
        } else {
            self.wrap(indent, indent + 2, &items.join(", "));
        }
    }

    /// `clauses` at column `col`, as many to a line as fit; a clause longer than a whole line
    /// is wrapped at word boundaries.
    fn clauses(&mut self, col: usize, clauses: &[String]) {
        let mut line = String::new();
        for c in clauses {
            let joined = if line.is_empty() {
                c.clone()
            } else {
                format!("{line} {c}")
            };
            if line.is_empty() || col + joined.chars().count() <= self.width {
                line = joined;
            } else {
                self.wrap(col, col, &std::mem::replace(&mut line, c.clone()));
            }
        }
        self.wrap(col, col, &line);
    }

    /// One outcome line: label, conditions and rule, then the ask terms.
    fn outcome(&mut self, label: &str, l: &OutcomeLine) {
        let head = format!("    {label:<LABEL$}");
        let conditions: Vec<String> = l
            .conditions
            .iter()
            .map(|c| phrase::condition(&c.path, &c.op, true))
            .collect();
        let main = phrase::when(&conditions);
        let rule = phrase::rule_ref(l.reason.as_ref(), &l.rule_id);
        let rule_one = rule.join(" ");
        let one = TEXT_COLUMN + main.chars().count() + RULE_GAP + rule_one.chars().count();
        if one <= self.width {
            let gap = " ".repeat(RULE_GAP);
            self.push(&format!("{head}{main}{gap}{rule_one}"));
        } else {
            self.wrap_after(head, TEXT_COLUMN, &main);
            self.clauses(TEXT_COLUMN, &rule);
        }
        if let Some(a) = &l.ask {
            self.clauses(TEXT_COLUMN, &phrase::ask_terms(a));
            if let Some(s) = &a.summary {
                self.line(TEXT_COLUMN, &phrase::ask_summary(s, true));
            }
        }
    }

    fn otherwise(&mut self, o: Outcome) {
        let head = format!("    {:<LABEL$}", phrase::OTHERWISE);
        self.wrap_after(head, TEXT_COLUMN, &phrase::otherwise(o));
    }
}

/// `text` split at spaces, keeping a JSON-quoted string (`"…"`, with `\"` inside) as one word.
fn words(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut open = false;
    for w in text.split(' ') {
        match out.last_mut() {
            Some(last) if open => {
                last.push(' ');
                last.push_str(w);
            }
            _ => out.push(w.to_owned()),
        }
        let unescaped = w
            .chars()
            .fold((0_usize, 0_usize), |(quotes, slashes), c| match c {
                '\\' => (quotes, slashes + 1),
                '"' if slashes % 2 == 0 => (quotes + 1, 0),
                _ => (quotes, 0),
            });
        open ^= unescaped.0 % 2 == 1;
    }
    out
}

/// Tools whose remaining lines and `otherwise` are the same.
struct Group<'a> {
    tools: Vec<&'a ToolCard>,
    lines: Vec<&'a OutcomeLine>,
    otherwise: Option<Outcome>,
}

/// The lines every tool of `s` has, when it has two tools or more.
fn shared(s: &ServerCard) -> Vec<&OutcomeLine> {
    match s.tools.split_first() {
        Some((first, rest)) if !rest.is_empty() => first
            .lines
            .iter()
            .filter(|l| rest.iter().all(|t| t.lines.contains(l)))
            .collect(),
        _ => Vec::new(),
    }
}

fn server(out: &mut Out, s: &ServerCard) {
    out.line(0, &phrase::server_heading(&s.server, &s.description));
    let common = shared(s);
    if !common.is_empty() {
        out.wrap(2, 4, &phrase::every_tool(&s.server));
        for l in &common {
            out.outcome(phrase::outcome_label(l.outcome), l);
        }
    }
    let mut groups: Vec<Group<'_>> = Vec::new();
    for t in &s.tools {
        let lines: Vec<&OutcomeLine> = t.lines.iter().filter(|l| !common.contains(l)).collect();
        match groups
            .iter_mut()
            .find(|g| g.lines == lines && g.otherwise == t.otherwise)
        {
            Some(g) => g.tools.push(t),
            None => groups.push(Group {
                tools: vec![t],
                lines,
                otherwise: t.otherwise,
            }),
        }
    }
    for g in &groups {
        let names: Vec<String> = g
            .tools
            .iter()
            .map(|t| phrase::tool_entry(t.tool.as_str(), t.destructive))
            .collect();
        out.wrap(2, 4, &names.join(", "));
        for l in &g.lines {
            out.outcome(phrase::outcome_label(l.outcome), l);
        }
        if let Some(o) = g.otherwise {
            out.otherwise(o);
        }
    }
    let extra: Vec<String> = s.extra_methods.iter().map(ToString::to_string).collect();
    out.wrap(2, 4, &phrase::methods_line(&extra));
    out.wrap(2, 4, &phrase::undeclared(&s.server));
}

fn network(out: &mut Out, card: &AgentCard) {
    out.wrap(0, 2, phrase::NETWORK);
    if card.egress.is_empty() && card.tcp_egress.is_empty() {
        out.wrap(2, 4, phrase::NO_EGRESS);
    }
    for e in &card.egress {
        egress(out, e, 2);
        if let Some(a) = e.access.as_deref().and_then(phrase::access_text) {
            out.wrap(4, 6, &a);
        }
        for r in &e.rules {
            out.wrap(4, 6, r);
        }
        narrowing(out, e, 4);
    }
    if !card.tcp_egress.is_empty() {
        out.wrap(2, 4, phrase::TCP_HEADING);
        for e in &card.tcp_egress {
            egress(out, e, 4);
            narrowing(out, e, 6);
        }
    }
}

fn egress(out: &mut Out, e: &EgressCard, indent: usize) {
    let line = phrase::egress_entry(e.name.as_str(), e.host.as_str(), &e.ports);
    out.wrap(indent, indent + 2, &line);
}

fn narrowing(out: &mut Out, e: &EgressCard, indent: usize) {
    if !e.allowed_ips.is_empty() {
        let ips: Vec<String> = e.allowed_ips.iter().map(ToString::to_string).collect();
        out.wrap(indent, indent + 2, &phrase::allowed_ips(&ips));
    }
    if !e.binaries.is_empty() {
        let bins: Vec<String> = e.binaries.iter().map(ToString::to_string).collect();
        out.wrap(indent, indent + 2, &phrase::only_from(&bins));
    }
}
