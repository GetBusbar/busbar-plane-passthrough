// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Route pattern compiler and matcher supporting exact paths, prefixes, globs (`*`, `**`, `?`),
//! catch-all (`/*`, `/**`), and bounded linear-time regular expressions (`~<pattern>`).
//!
//! Uses zero external regex dependencies and evaluates regular expressions with a single-pass
//! Thompson NFA simulation so matching is strictly linear in input length with no catastrophic
//! backtracking.

use std::cmp::Reverse;
use std::fmt;

/// Maximum number of NFA states allowed for a compiled regex pattern.
const MAX_NFA_STATES: usize = 512;

/// Maximum parenthesized group nesting depth allowed in a regex pattern.
const MAX_REGEX_DEPTH: usize = 32;

/// Maximum input path length evaluated by a regex route pattern.
pub(crate) const MAX_REGEX_INPUT_LEN: usize = 8192;

/// A compiled route match pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Pattern {
    /// Catch-all (`/*` or `/**`): matches every path.
    CatchAll,
    /// Exact path match (`/v1/items`).
    Exact(String),
    /// Segment-boundary prefix match (`/api/*` or `/api/**`): matches `/api` and `/api/...`.
    Prefix(String),
    /// Glob match supporting `*` (single segment), `**` (multi-segment), and `?` (one non-`/` byte).
    Glob(String),
    /// Regular expression match (`~<expr>`).
    Regex(Nfa),
}

/// Pattern compilation error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PatternError(pub(crate) String);

impl fmt::Display for PatternError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Pattern {
    /// Compile a route `match:` pattern string.
    ///
    /// Rules:
    /// - `~<expr>`: regular expression (unanchored unless `^`/`$` are written).
    /// - `/*` or `/**`: catch-all matching any path.
    /// - `<prefix>/*` or `<prefix>/**` with no other wildcard characters: segment-boundary prefix.
    /// - Any pattern containing `*` or `?`: glob pattern.
    /// - Otherwise: exact path match.
    pub(crate) fn compile(raw: &str) -> Result<Self, PatternError> {
        if raw.is_empty() {
            return Err(PatternError("route match pattern must not be empty".into()));
        }
        if let Some(expr) = raw.strip_prefix('~') {
            if expr.is_empty() {
                return Err(PatternError("regex route pattern must not be empty".into()));
            }
            return Ok(Self::Regex(Nfa::compile(expr)?));
        }
        if !raw.starts_with('/') {
            return Err(PatternError(
                "route match pattern must start with `/` (or `~` for regex)".into(),
            ));
        }
        if raw == "/*" || raw == "/**" {
            return Ok(Self::CatchAll);
        }
        if let Some(prefix) = raw.strip_suffix("/**").or_else(|| raw.strip_suffix("/*")) {
            if !prefix.is_empty() && !prefix.contains(['*', '?']) {
                return Ok(Self::Prefix(prefix.to_owned()));
            }
        }
        if raw.contains(['*', '?']) {
            return Ok(Self::Glob(raw.to_owned()));
        }
        Ok(Self::Exact(raw.to_owned()))
    }

    /// Specificity sort key: exact > longest prefix > glob (most literal bytes) > regex > catch-all.
    pub(crate) fn specificity_key(&self) -> (u8, Reverse<usize>) {
        match self {
            Self::Exact(exact) => (0, Reverse(exact.len())),
            Self::Prefix(prefix) => (1, Reverse(prefix.len())),
            Self::Glob(glob) => (
                2,
                Reverse(glob.bytes().filter(|&b| b != b'*' && b != b'?').count()),
            ),
            Self::Regex(_) => (3, Reverse(0)),
            Self::CatchAll => (4, Reverse(0)),
        }
    }

    /// Return `true` if `path` matches this compiled pattern.
    pub(crate) fn matches(&self, path: &str) -> bool {
        match self {
            Self::CatchAll => true,
            Self::Exact(exact) => path == exact,
            Self::Prefix(prefix) => is_segment_prefix(path, prefix),
            Self::Glob(glob) => glob_matches(glob.as_bytes(), path.as_bytes()),
            Self::Regex(nfa) => nfa.is_match(path.as_bytes()),
        }
    }

    /// Return `true` if this pattern can ever match a path that `strip_prefix` would apply to.
    pub(crate) fn can_match_prefix(&self, strip_prefix: &str) -> bool {
        let trimmed = strip_prefix.trim_end_matches('/');
        if trimmed.is_empty() {
            return true;
        }
        match self {
            Self::CatchAll | Self::Regex(_) => true,
            Self::Exact(exact) => is_segment_prefix(exact, trimmed),
            Self::Prefix(prefix) => {
                is_segment_prefix(prefix, trimmed) || is_segment_prefix(trimmed, prefix)
            }
            Self::Glob(glob) => {
                let lit = match glob.find(['*', '?']) {
                    Some(idx) => &glob[..idx],
                    None => glob.as_str(),
                };
                trimmed.starts_with(lit) || is_segment_prefix(lit, trimmed)
            }
        }
    }
}

fn is_segment_prefix(path: &str, prefix: &str) -> bool {
    match path.strip_prefix(prefix) {
        Some("") => true,
        Some(rest) => rest.starts_with('/'),
        None => false,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GlobTok {
    Lit(u8),
    QMark,
    Star,
    DoubleStar,
}

fn tokenize_glob(pat: &[u8]) -> Vec<GlobTok> {
    let mut tokens = Vec::with_capacity(pat.len());
    let mut i = 0;
    while i < pat.len() {
        if pat[i] == b'*' {
            if i + 1 < pat.len() && pat[i + 1] == b'*' {
                while i + 1 < pat.len() && pat[i + 1] == b'*' {
                    i += 1;
                }
                tokens.push(GlobTok::DoubleStar);
            } else {
                tokens.push(GlobTok::Star);
            }
        } else if pat[i] == b'?' {
            tokens.push(GlobTok::QMark);
        } else {
            tokens.push(GlobTok::Lit(pat[i]));
        }
        i += 1;
    }
    tokens
}

fn glob_epsilon_close(states: &mut [bool], tokens: &[GlobTok]) {
    for (i, tok) in tokens.iter().enumerate() {
        if states[i] && matches!(tok, GlobTok::Star | GlobTok::DoubleStar) {
            states[i + 1] = true;
        }
    }
}

/// Linear-time O(pattern * text) glob matcher:
/// - `**` matches zero or more bytes (including `/`), and `/**/` also matches `/` (zero segments),
/// - `*` matches zero or more bytes other than `/`,
/// - `?` matches any single byte other than `/`.
fn glob_matches(pat: &[u8], text: &[u8]) -> bool {
    let tokens = tokenize_glob(pat);
    let m = tokens.len();
    let mut cur = vec![false; m + 1];
    let mut nxt = vec![false; m + 1];
    cur[0] = true;
    glob_epsilon_close(&mut cur, &tokens);

    for &b in text {
        nxt.fill(false);
        let mut any = false;
        for (i, &tok) in tokens.iter().enumerate() {
            if !cur[i] {
                continue;
            }
            match tok {
                GlobTok::Lit(c) if b == c => {
                    nxt[i + 1] = true;
                    any = true;
                    if c == b'/'
                        && i + 2 < m
                        && tokens[i + 1] == GlobTok::DoubleStar
                        && tokens[i + 2] == GlobTok::Lit(b'/')
                    {
                        nxt[i + 3] = true;
                    }
                }
                GlobTok::QMark if b != b'/' => {
                    nxt[i + 1] = true;
                    any = true;
                }
                GlobTok::Star if b != b'/' => {
                    nxt[i] = true;
                    any = true;
                }
                GlobTok::DoubleStar => {
                    nxt[i] = true;
                    any = true;
                }
                _ => {}
            }
        }
        if !any {
            return false;
        }
        glob_epsilon_close(&mut nxt, &tokens);
        core::mem::swap(&mut cur, &mut nxt);
    }

    cur[m]
}

/// One NFA state for bounded linear-time regex evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
enum State {
    Byte(u8, usize),
    Any(usize),
    Class {
        negated: bool,
        ranges: Vec<(u8, u8)>,
        next: usize,
    },
    AnchorStart(usize),
    AnchorEnd(usize),
    Split(usize, usize),
    Jump(usize),
    Accept,
}

/// Compiled Thompson NFA for a route regular expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Nfa {
    states: Vec<State>,
    start: usize,
    start_anchored: bool,
}

impl Nfa {
    /// Compile a bounded regular expression into a Thompson NFA.
    ///
    /// Supports literals, `.`, `^`, `$`, `*`, `+`, `?`, `|`, `(...)`, `[a-z0-9_-]`, `[^...]`,
    /// class escapes (`\d`, `\w`, `\s` both inside and outside `[...]`), and metacharacter
    /// escapes (`\.`, `\/`, `\\`, etc.). Unsupported constructs such as `{m,n}`, `\D`, `\b`
    /// are refused.
    pub(crate) fn compile(expr: &str) -> Result<Self, PatternError> {
        let mut compiler = RegexCompiler {
            bytes: expr.as_bytes(),
            pos: 0,
            depth: 0,
            states: Vec::new(),
        };
        let frag = compiler.parse_alt()?;
        if compiler.pos != compiler.bytes.len() {
            return Err(PatternError(format!(
                "unexpected token at byte {} in regex `{expr}`",
                compiler.pos
            )));
        }
        let accept = compiler.push(State::Accept)?;
        compiler.patch(frag.out, accept);
        let start_anchored = is_start_anchored(&compiler.states, frag.start);
        Ok(Self {
            states: compiler.states,
            start: frag.start,
            start_anchored,
        })
    }

    /// Return `true` if `input` matches the compiled NFA in a single O(input * states) pass.
    pub(crate) fn is_match(&self, input: &[u8]) -> bool {
        if input.len() > MAX_REGEX_INPUT_LEN {
            return false;
        }
        let n = self.states.len();
        let mut current = vec![false; n];
        let mut next = vec![false; n];
        let mut stack = Vec::new();

        self.add_epsilon(self.start, 0, input.len(), &mut current, &mut stack);
        if self.has_accept(&current) {
            return true;
        }

        for (pos, &byte) in input.iter().enumerate() {
            let pos_after = pos + 1;
            next.fill(false);
            let mut any_next = false;
            for (idx, &active) in current.iter().enumerate() {
                if !active {
                    continue;
                }
                match &self.states[idx] {
                    State::Byte(want, target) if *want == byte => {
                        any_next = true;
                        self.add_epsilon(*target, pos_after, input.len(), &mut next, &mut stack);
                    }
                    State::Any(target) => {
                        any_next = true;
                        self.add_epsilon(*target, pos_after, input.len(), &mut next, &mut stack);
                    }
                    State::Class {
                        negated,
                        ranges,
                        next: target,
                    } => {
                        let hit = ranges.iter().any(|&(lo, hi)| byte >= lo && byte <= hi);
                        if hit != *negated {
                            any_next = true;
                            self.add_epsilon(
                                *target,
                                pos_after,
                                input.len(),
                                &mut next,
                                &mut stack,
                            );
                        }
                    }
                    _ => {}
                }
            }
            if !self.start_anchored {
                // Seed the start state at `pos_after` so unanchored patterns (and unanchored
                // alternatives in `^/a|/b$`) match at any offset in one linear pass.
                self.add_epsilon(self.start, pos_after, input.len(), &mut next, &mut stack);
            } else if !any_next {
                return false;
            }
            core::mem::swap(&mut current, &mut next);
            if self.has_accept(&current) {
                return true;
            }
        }
        false
    }

    fn has_accept(&self, active: &[bool]) -> bool {
        active
            .iter()
            .enumerate()
            .any(|(i, &on)| on && matches!(self.states[i], State::Accept))
    }

    fn add_epsilon(
        &self,
        state: usize,
        pos: usize,
        len: usize,
        set: &mut [bool],
        stack: &mut Vec<usize>,
    ) {
        stack.clear();
        stack.push(state);
        while let Some(id) = stack.pop() {
            if set[id] {
                continue;
            }
            set[id] = true;
            match self.states[id] {
                State::Split(a, b) => {
                    stack.push(a);
                    stack.push(b);
                }
                State::Jump(target) => stack.push(target),
                State::AnchorStart(target) if pos == 0 => stack.push(target),
                State::AnchorEnd(target) if pos == len => stack.push(target),
                _ => {}
            }
        }
    }
}

/// Return `true` if every path from `start` passes through `AnchorStart` before reaching any
/// consuming state, `AnchorEnd`, or `Accept`. Such patterns cannot match starting at `pos > 0`.
fn is_start_anchored(states: &[State], start: usize) -> bool {
    let mut seen = vec![false; states.len()];
    let mut stack = vec![start];
    while let Some(id) = stack.pop() {
        if seen[id] {
            continue;
        }
        seen[id] = true;
        match states[id] {
            State::Split(a, b) => {
                stack.push(a);
                stack.push(b);
            }
            State::Jump(target) => stack.push(target),
            State::AnchorStart(_) => {}
            State::Byte(..)
            | State::Any(_)
            | State::Class { .. }
            | State::AnchorEnd(_)
            | State::Accept => return false,
        }
    }
    true
}

struct Fragment {
    start: usize,
    out: Vec<usize>,
}

struct RegexCompiler<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
    states: Vec<State>,
}

enum ClassAtom {
    Byte(u8),
    Ranges(Vec<(u8, u8)>),
}

fn is_escapable_meta(b: u8) -> bool {
    matches!(
        b,
        b'.' | b'/'
            | b'\\'
            | b'^'
            | b'$'
            | b'*'
            | b'+'
            | b'?'
            | b'('
            | b')'
            | b'['
            | b']'
            | b'{'
            | b'}'
            | b'|'
            | b'-'
    )
}

fn shorthand_ranges(esc: u8) -> Option<Vec<(u8, u8)>> {
    match esc {
        b'd' => Some(vec![(b'0', b'9')]),
        b'w' => Some(vec![(b'0', b'9'), (b'A', b'Z'), (b'a', b'z'), (b'_', b'_')]),
        b's' => Some(vec![(b' ', b' '), (b'\t', b'\r')]),
        _ => None,
    }
}

impl RegexCompiler<'_> {
    fn push(&mut self, state: State) -> Result<usize, PatternError> {
        if self.states.len() >= MAX_NFA_STATES {
            return Err(PatternError(
                "regex pattern exceeds maximum state count".into(),
            ));
        }
        let id = self.states.len();
        self.states.push(state);
        Ok(id)
    }

    fn patch(&mut self, outs: Vec<usize>, target: usize) {
        for idx in outs {
            match &mut self.states[idx] {
                State::Byte(_, next)
                | State::Any(next)
                | State::Class { next, .. }
                | State::AnchorStart(next)
                | State::AnchorEnd(next)
                | State::Jump(next) => *next = target,
                State::Split(_, b) => *b = target,
                State::Accept => {}
            }
        }
    }

    fn parse_alt(&mut self) -> Result<Fragment, PatternError> {
        let mut lhs = self.parse_concat()?;
        while self.pos < self.bytes.len() && self.bytes[self.pos] == b'|' {
            self.pos += 1;
            let rhs = self.parse_concat()?;
            let split = self.push(State::Split(lhs.start, rhs.start))?;
            let mut out = lhs.out;
            out.extend(rhs.out);
            lhs = Fragment { start: split, out };
        }
        Ok(lhs)
    }

    fn parse_concat(&mut self) -> Result<Fragment, PatternError> {
        let mut acc: Option<Fragment> = None;
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'|' | b')' => break,
                _ => {
                    let item = self.parse_quantified()?;
                    acc = Some(match acc {
                        None => item,
                        Some(prev) => {
                            self.patch(prev.out, item.start);
                            Fragment {
                                start: prev.start,
                                out: item.out,
                            }
                        }
                    });
                }
            }
        }
        match acc {
            Some(frag) => Ok(frag),
            None => {
                let jump = self.push(State::Jump(0))?;
                Ok(Fragment {
                    start: jump,
                    out: vec![jump],
                })
            }
        }
    }

    fn parse_quantified(&mut self) -> Result<Fragment, PatternError> {
        let mut frag = self.parse_atom()?;
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'*' => {
                    self.pos += 1;
                    let split = self.push(State::Split(frag.start, 0))?;
                    self.patch(frag.out, split);
                    frag = Fragment {
                        start: split,
                        out: vec![split],
                    };
                }
                b'+' => {
                    self.pos += 1;
                    let split = self.push(State::Split(frag.start, 0))?;
                    self.patch(frag.out, split);
                    frag = Fragment {
                        start: frag.start,
                        out: vec![split],
                    };
                }
                b'?' => {
                    self.pos += 1;
                    let split = self.push(State::Split(frag.start, 0))?;
                    let mut out = frag.out;
                    out.push(split);
                    frag = Fragment { start: split, out };
                }
                b'{' | b'}' => {
                    return Err(PatternError(
                        "bounded repetition `{...}` is not supported in regex".into(),
                    ));
                }
                _ => break,
            }
        }
        Ok(frag)
    }

    fn parse_atom(&mut self) -> Result<Fragment, PatternError> {
        let byte = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| PatternError("unexpected end of regex".into()))?;
        match byte {
            b'(' => {
                if self.depth >= MAX_REGEX_DEPTH {
                    return Err(PatternError(
                        "regex pattern exceeds maximum nesting depth".into(),
                    ));
                }
                self.depth += 1;
                self.pos += 1;
                let inner = self.parse_alt()?;
                if self.bytes.get(self.pos) != Some(&b')') {
                    return Err(PatternError("unclosed `(` in regex".into()));
                }
                self.pos += 1;
                self.depth -= 1;
                Ok(inner)
            }
            b'[' => self.parse_class(),
            b'.' => {
                self.pos += 1;
                let s = self.push(State::Any(0))?;
                Ok(Fragment {
                    start: s,
                    out: vec![s],
                })
            }
            b'^' => {
                self.pos += 1;
                let s = self.push(State::AnchorStart(0))?;
                Ok(Fragment {
                    start: s,
                    out: vec![s],
                })
            }
            b'$' => {
                self.pos += 1;
                let s = self.push(State::AnchorEnd(0))?;
                Ok(Fragment {
                    start: s,
                    out: vec![s],
                })
            }
            b'\\' => self.parse_escape(),
            b'{' | b'}' => Err(PatternError(
                "bounded repetition `{...}` is not supported in regex".into(),
            )),
            b'*' | b'+' | b'?' | b'|' | b')' => Err(PatternError(format!(
                "unexpected quantifier or operator `{}` in regex",
                char::from(byte)
            ))),
            lit => {
                self.pos += 1;
                let s = self.push(State::Byte(lit, 0))?;
                Ok(Fragment {
                    start: s,
                    out: vec![s],
                })
            }
        }
    }

    fn parse_escape(&mut self) -> Result<Fragment, PatternError> {
        self.pos += 1;
        let esc = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| PatternError("trailing backslash in regex".into()))?;
        self.pos += 1;
        let s = if let Some(ranges) = shorthand_ranges(esc) {
            self.push(State::Class {
                negated: false,
                ranges,
                next: 0,
            })?
        } else if is_escapable_meta(esc) {
            self.push(State::Byte(esc, 0))?
        } else {
            return Err(PatternError(format!(
                "unsupported escape `\\{}` in regex",
                char::from(esc)
            )));
        };
        Ok(Fragment {
            start: s,
            out: vec![s],
        })
    }

    fn parse_class(&mut self) -> Result<Fragment, PatternError> {
        self.pos += 1;
        let negated = if self.bytes.get(self.pos) == Some(&b'^') {
            self.pos += 1;
            true
        } else {
            false
        };
        let mut ranges = Vec::new();
        let mut first = true;
        while self.pos < self.bytes.len() {
            let ch = self.bytes[self.pos];
            if ch == b']' && !first {
                self.pos += 1;
                let s = self.push(State::Class {
                    negated,
                    ranges,
                    next: 0,
                })?;
                return Ok(Fragment {
                    start: s,
                    out: vec![s],
                });
            }
            first = false;
            match self.read_class_atom()? {
                ClassAtom::Ranges(shorthand) => {
                    ranges.extend(shorthand);
                }
                ClassAtom::Byte(lo) => {
                    if self.bytes.get(self.pos) == Some(&b'-')
                        && self.bytes.get(self.pos + 1).is_some_and(|&b| b != b']')
                    {
                        self.pos += 1;
                        let ClassAtom::Byte(hi) = self.read_class_atom()? else {
                            return Err(PatternError(
                                "character class shorthand cannot end a range in regex".into(),
                            ));
                        };
                        if lo > hi {
                            return Err(PatternError("inverted character range in regex".into()));
                        }
                        ranges.push((lo, hi));
                    } else {
                        ranges.push((lo, lo));
                    }
                }
            }
        }
        Err(PatternError("unclosed `[` in regex".into()))
    }

    fn read_class_atom(&mut self) -> Result<ClassAtom, PatternError> {
        let b = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| PatternError("unclosed `[` in regex".into()))?;
        self.pos += 1;
        if b == b'\\' {
            let esc = *self
                .bytes
                .get(self.pos)
                .ok_or_else(|| PatternError("trailing backslash in character class".into()))?;
            self.pos += 1;
            if let Some(ranges) = shorthand_ranges(esc) {
                Ok(ClassAtom::Ranges(ranges))
            } else if is_escapable_meta(esc) {
                Ok(ClassAtom::Byte(esc))
            } else {
                Err(PatternError(format!(
                    "unsupported escape `\\{}` in character class",
                    char::from(esc)
                )))
            }
        } else {
            Ok(ClassAtom::Byte(b))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_pattern_matches_only_exact_path() {
        let p = Pattern::compile("/v1/health").expect("valid");
        assert!(p.matches("/v1/health"));
        assert!(!p.matches("/v1/health/"));
        assert!(!p.matches("/v1/healthz"));
        assert!(!p.matches("/v1"));
    }

    #[test]
    fn prefix_pattern_respects_segment_boundary() {
        let p = Pattern::compile("/api/v1/*").expect("valid");
        assert!(p.matches("/api/v1"));
        assert!(p.matches("/api/v1/"));
        assert!(p.matches("/api/v1/users/42"));
        assert!(!p.matches("/api/v10/users"));
        assert!(!p.matches("/api"));
    }

    #[test]
    fn catch_all_matches_every_path() {
        for raw in ["/*", "/**"] {
            let p = Pattern::compile(raw).expect("valid");
            assert!(p.matches("/"));
            assert!(p.matches("/anything"));
            assert!(p.matches("/a/b/c/d"));
        }
    }

    #[test]
    fn glob_pattern_supports_single_and_multi_segment_wildcards() {
        let single = Pattern::compile("/v1/*/status").expect("valid");
        assert!(single.matches("/v1/orders/status"));
        assert!(!single.matches("/v1/orders/sub/status"));

        let multi = Pattern::compile("/files/**/*.bin").expect("valid");
        assert!(multi.matches("/files/c.bin"));
        assert!(multi.matches("/files/a/c.bin"));
        assert!(multi.matches("/files/a/b/c.bin"));
        assert!(multi.matches("/files/a/b/c/d/e.bin"));
        assert!(!multi.matches("/files/a/b/c.txt"));

        // Linear-time glob evaluation on pathological patterns.
        let quad = Pattern::compile("/**a*b").expect("valid");
        let long_a = format!("/{}", "a".repeat(4000));
        assert!(!quad.matches(&long_a));

        // Non-regex patterns must start with `/`.
        assert!(Pattern::compile("api/*").is_err());
        assert!(Pattern::compile("health").is_err());

        let q = Pattern::compile("/item/?").expect("valid");
        assert!(q.matches("/item/a"));
        assert!(!q.matches("/item/ab"));
        assert!(!q.matches("/item//"));
    }

    #[test]
    fn regex_pattern_matches_and_rejects_invalid_syntax() {
        let p = Pattern::compile("~^/v[0-9]+/(users|teams)/[a-z0-9_-]+$").expect("valid");
        assert!(p.matches("/v2/users/alice_01"));
        assert!(p.matches("/v10/teams/core-eng"));
        assert!(!p.matches("/v2/orgs/core"));
        assert!(!p.matches("/v2/users/alice/extra"));

        // P2-41: `^` in alternation only anchors its own branch.
        let alt = Pattern::compile("~^/a|/b$").expect("valid");
        assert!(alt.matches("/a"));
        assert!(alt.matches("/a/more"));
        assert!(!alt.matches("/x/a"));
        assert!(alt.matches("/b"));
        assert!(alt.matches("/x/b"));
        assert!(!alt.matches("/b/x"));

        // P2-42: class escapes work inside `[...]` and unsupported syntax is refused.
        let cls = Pattern::compile("~^/[\\d]+/[\\w-]+$").expect("valid");
        assert!(cls.matches("/42/item_1-a"));
        assert!(!cls.matches("/abc/item_1"));

        assert!(Pattern::compile("~").is_err());
        assert!(Pattern::compile("~^/unclosed(").is_err());
        assert!(Pattern::compile("~^/[z-a]").is_err());
        assert!(Pattern::compile("~*bad").is_err());
        assert!(Pattern::compile("~^/v[0-9]{1,3}$").is_err());
        assert!(Pattern::compile("~^/\\D+$").is_err());
        assert!(Pattern::compile("~^/\\bfoo$").is_err());
        assert!(Pattern::compile("~^/[\\D]+$").is_err());

        // Deep parenthesized nesting is refused before stack overflow.
        let deep = format!(
            "~{}a{}",
            "(".repeat(MAX_REGEX_DEPTH + 1),
            ")".repeat(MAX_REGEX_DEPTH + 1)
        );
        assert!(Pattern::compile(&deep).is_err());

        // Start-anchored regexes are detected and exit early on mismatch.
        let anchored = Pattern::compile("~^/api/v1$").expect("valid");
        assert!(anchored.matches("/api/v1"));
        assert!(!anchored.matches(&format!("/x{}", "a".repeat(4000))));

        // P1-23: long unanchored regex input is linear and capped at MAX_REGEX_INPUT_LEN.
        let unanchored = Pattern::compile("~a.*b$").expect("valid");
        let long_a = "a".repeat(4000);
        assert!(!unanchored.matches(&long_a));
        let over_cap = format!("{}b", "a".repeat(MAX_REGEX_INPUT_LEN));
        assert!(!unanchored.matches(&over_cap));
    }
}
