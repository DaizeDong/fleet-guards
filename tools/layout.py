"""Companion layout v2: compile a source repository's layout.json and resolve paths by address.

layout.json is one tree, designed from what the skill does. Every node has an address (its key,
unique across the layout); code asks for an address and the tree decides where it lives:

    lay = load(source_root)                         # compile REPO/layout.json, find the companion
    lay.path("cursor")                              # pure computation, no disk access
    lay.read_path("observations", machine="legacy", month="2026-11")   # Path, or None if absent
    lay.write_path("observations", month="2026-12") # binds {machine}; creates the parent directory
    for path, params in lay.entries("observations"): ...
    lay.owner(abs_path)                             # (address, params, rest) or None

Places: `companion` (config/, secrets/, data/ and pinned nodes at the root), each orphan branch
(the worktree <companion>/.git/<branch>), and `local` (%LOCALAPPDATA%/skill-local/<skill>-<id8>,
losable caches only). The grammar is docs/STORAGE_CONTRACT.md section "Version 2"; the design
and the reasons are skill-smith's reference/companion-layout.md. storage_contract.py (version 1)
is unchanged and serves repositories that have not migrated. Stdlib only.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import unicodedata

LAYOUT = "layout.json"
GRAMMAR = 2
SECTIONS = ("config", "secrets", "data")
OPTIONAL_PARTS = ("automation", "notes")
RESERVED = {"config", "secrets", "data", "notes", "automation", "readme.md", ".companion", ".skill-config.json"}
FORMATS = {"json", "jsonl", "md", "text", "lines", "xlsx", "sqlite", "binary"}
WRITERS = {"skill", "owner", "importer"}
TRACK = {"versioned", "local"}
RECOVERY = {"credential-store", "re-login", "provision", "never-regenerate"}
NODE_KEYS = {"path", "entry", "params", "each", "nodes", "type", "description", "format", "schema",
             "writer", "rebuild", "protect", "pinned", "track", "recovery"}
ADDRESS = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")
PARAM = re.compile(r"\{([a-z][a-z0-9_]*)\}")
MACHINE = "machine"
MACHINE_PATTERN = r"[a-z0-9][a-z0-9-]*"
MACHINE_ENV = "CLAUDE_MACHINE_ID"
LEGACY = "legacy"
DEVICE = re.compile(r"(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[0-9¹²³]|LPT[0-9¹²³])(\..*)?\Z", re.I)
# Character classes that accept both cases of a letter, or a path separator: never canonical.
LOOSE = re.compile(r"\\[wWsSDB]|(?<!\\)\.|\[\^|\(\?[a-zA-Z]*i")


class LayoutError(ValueError):
    """A malformed layout, an unknown address or a bad parameter. The message names the address."""


class BranchError(RuntimeError):
    """A branch worktree is missing, or is not <companion>/.git/<branch> on that branch."""


def fold(text):
    return unicodedata.normalize("NFC", text).casefold()


def _relative(value, where):
    """A portable relative POSIX path (templates allowed) without traversal or repository metadata."""
    if not isinstance(value, str) or not value or "\\" in value or ":" in value or value.startswith("/"):
        raise LayoutError("%s: path must be a nonempty relative POSIX path" % where)
    for part in value.split("/"):
        if part in ("", ".", "..") or part.endswith((" ", ".")):
            raise LayoutError("%s: path has an empty, dot or traversal segment" % where)
        if fold(part) == ".git" or any(ord(c) < 32 or c in '<>|"*?' for c in part):
            raise LayoutError("%s: repository metadata or an invalid character in the path" % where)
        if not PARAM.search(part) and DEVICE.match(part):
            raise LayoutError("%s: path contains a reserved Windows name" % where)
    return value


def _pattern(name, regex, where):
    if not isinstance(regex, str) or not regex:
        raise LayoutError("%s: parameter %s needs a regex" % (where, name))
    if LOOSE.search(regex) or (re.search(r"(?<!\\)[a-z]", regex.replace("\\d", "")) and re.search(r"[A-Z]", regex)):
        raise LayoutError("%s: parameter %s is not canonical; use explicit one-case classes such as "
                          "[a-z0-9-] (no ., \\w, \\S, negated classes or ignore-case)" % (where, name))
    try:
        compiled = re.compile("(?:%s)" % regex)
    except re.error as exc:
        raise LayoutError("%s: parameter %s: %s" % (where, name, exc)) from None
    if any(compiled.fullmatch(probe) for probe in ("/", "\\", "..", ".", "a/b", "a\\b")):
        raise LayoutError("%s: parameter %s can match a separator or a dot segment" % (where, name))
    return compiled


class Node:
    """One addressed node. `template` is relative to its place root; `exclusive` marks a directory it owns."""

    def __init__(self, address, spec, place, section, template, params, shape, parent):
        self.address, self.spec, self.place, self.section = address, spec, place, section
        self.template, self.params, self.shape, self.parent = template, params, shape, parent
        self.description = spec.get("description", "")
        self.format = spec.get("format")
        self.writer = "owner" if section == "config" else spec.get("writer", "skill")
        self.protect = bool(spec.get("protect"))
        self.pinned = bool(spec.get("pinned"))
        self.rebuild = spec.get("rebuild")
        self.track = spec.get("track")
        self.recovery = spec.get("recovery")
        self.children = []
        self.dir = None

    @property
    def exclusive(self):
        return self.shape in ("collection", "each", "tree")

    def names(self):
        return PARAM.findall(self.template or "")

    def __repr__(self):
        return "Node(%s, %s:%s)" % (self.address, self.place, self.template)


def _segments(template):
    return template.split("/") if template else []


def _segment_regex(segment, params):
    out, last = "", 0
    for m in PARAM.finditer(segment):
        out += re.escape(segment[last:m.start()]) + "(?P<%s>%s)" % (m.group(1), params[m.group(1)].pattern)
        last = m.end()
    return out + re.escape(segment[last:])


def _template_regex(template, params, prefix=False):
    body = "/".join(_segment_regex(s, params) for s in _segments(template))
    return re.compile(body + ("(?:/(?P<_rest>.+))?\\Z" if prefix else "\\Z"))


def _may_equal(a, b, pa, pb):
    """Could segment a and segment b name the same file on a case-folding filesystem?"""
    if not PARAM.search(a) and not PARAM.search(b):
        return fold(a) == fold(b)
    if PARAM.search(a) and PARAM.search(b):
        return True
    literal, templ, params = (a, b, pb) if not PARAM.search(a) else (b, a, pa)
    rx = re.compile(_segment_regex(templ, params) + r"\Z")
    return any(rx.match(v) for v in {literal, literal.lower(), literal.upper(), fold(literal)})


def _inside(inner, outer, pi, po):
    """Could path `inner` be equal to or below directory `outer`?"""
    a, b = _segments(inner), _segments(outer)
    return len(a) >= len(b) and all(_may_equal(x, y, pi, po) for x, y in zip(a, b))


class Layout:
    def __init__(self, value, source_root=None, companion=None, environ=None):
        self.environ = os.environ if environ is None else environ
        self.source_root = Path(source_root) if source_root else None
        if not isinstance(value, dict) or value.get("layout_version") != GRAMMAR:
            raise LayoutError("layout.json requires layout_version %d" % GRAMMAR)
        extra = set(value) - {"layout_version", "skill", "companion", "branches", "local", "description"}
        if extra:
            raise LayoutError("layout.json: unknown top-level keys %s" % ", ".join(sorted(extra)))
        skill = value.get("skill")
        if not isinstance(skill, str) or not ADDRESS.match(skill):
            raise LayoutError("layout.json requires a kebab-case skill name")
        self.skill, self.value, self.nodes = skill, value, {}
        comp = value.get("companion") or {}
        if not isinstance(comp, dict) or set(comp) - set(SECTIONS) - {"optional"}:
            raise LayoutError("companion holds only config, secrets, data and optional")
        self.optional = list(comp.get("optional") or [])
        if any(p not in OPTIONAL_PARTS for p in self.optional):
            raise LayoutError("companion.optional selects only %s" % ", ".join(OPTIONAL_PARTS))
        for section in SECTIONS:
            body = comp.get(section) or {}
            self._group(body, section, "companion", section, section, {}, None)
        branches = value.get("branches") or {}
        if not isinstance(branches, dict):
            raise LayoutError("branches must be an object")
        for name, body in branches.items():
            if not ADDRESS.match(name) or not isinstance(body, dict) or not str(body.get("description", "")).strip():
                raise LayoutError("branch %s needs a kebab-case name and a description" % name)
            self._group(body, "branch:" + name, "branch:" + name, name, "", {}, None)
        self._group(value.get("local") or {}, "local", "local", "local", "", {}, None)
        self._check_ownership()
        self.companion = None
        self._companion_arg = companion

    # --- compile ------------------------------------------------------------------------------
    def _group(self, body, where, place, section, base, params, parent):
        if not isinstance(body, dict):
            raise LayoutError("%s must be an object" % where)
        nodes = body.get("nodes") or {}
        if not isinstance(nodes, dict):
            raise LayoutError("%s: nodes must be an object" % where)
        for address, spec in nodes.items():
            self._node(address, spec, place, section, base, params, parent)

    def _node(self, address, spec, place, section, base, params, parent):
        if not isinstance(address, str) or not ADDRESS.match(address):
            raise LayoutError("address %r: use [a-z0-9-]" % address)
        if address in self.nodes:
            raise LayoutError("address %s is declared twice" % address)
        if not isinstance(spec, dict):
            raise LayoutError("%s must be an object" % address)
        unknown = set(spec) - NODE_KEYS
        if unknown:
            raise LayoutError("%s: unknown keys %s" % (address, ", ".join(sorted(unknown))))
        if "format" in spec and spec["format"] not in FORMATS:
            raise LayoutError("%s: format must be one of %s" % (address, ", ".join(sorted(FORMATS))))
        if spec.get("writer", "skill") not in WRITERS:
            raise LayoutError("%s: writer must be skill, owner or importer" % address)
        if section == "config" and spec.get("writer", "owner") != "owner":
            raise LayoutError("%s: config is always written by the owner" % address)
        for flag in ("protect", "pinned"):
            if flag in spec and not isinstance(spec[flag], bool):
                raise LayoutError("%s: %s is a boolean" % (address, flag))
        if section == "secrets":
            if spec.get("track") not in TRACK or spec.get("recovery") not in RECOVERY:
                raise LayoutError("%s: a secret declares track (%s) and recovery (%s)"
                                  % (address, "|".join(sorted(TRACK)), "|".join(sorted(RECOVERY))))
        elif "track" in spec or "recovery" in spec:
            raise LayoutError("%s: track and recovery are for secrets only" % address)
        if spec.get("pinned") and (section != "data" or parent is not None):
            raise LayoutError("%s: only a top-level data node may be pinned" % address)
        own = dict(params)
        raw = spec.get("params") or {}
        if not isinstance(raw, dict):
            raise LayoutError("%s: params must be an object" % address)
        for name, regex in raw.items():
            if name == MACHINE or name in own or not re.fullmatch(r"[a-z][a-z0-9_]*", name):
                raise LayoutError("%s: parameter %s is built in, inherited or misnamed" % (address, name))
            own[name] = _pattern(name, regex, address)
        has = lambda k: k in spec
        if spec.get("type") not in (None, "tree"):
            raise LayoutError("%s: type is only \"tree\"" % address)
        if spec.get("type") == "tree":
            shape = "tree"
        elif has("each"):
            shape = "each"
        elif has("entry"):
            shape = "collection"
        elif has("nodes"):
            shape = "group"
        else:
            shape = "file"
        if shape != "group" and not has("path"):
            raise LayoutError("%s: a %s needs a path" % (address, shape))
        if shape in ("file", "collection", "tree") and has("nodes"):
            raise LayoutError("%s: a %s has no child nodes" % (address, shape))
        if shape in ("tree", "group", "each") and has("entry"):
            raise LayoutError("%s: entry belongs to a collection" % address)
        if shape != "group" and not str(spec.get("description", "")).strip():
            raise LayoutError("%s: description is required" % address)
        path = spec.get("path")
        if path is not None:
            _relative(path, address)
            if PARAM.search(path):
                raise LayoutError("%s: path is literal; parameters go in entry or each" % address)
        if section == "data" and spec.get("pinned"):
            here = path
        else:
            here = "/".join(p for p in (base, path) if p)
        if place == "companion" and parent is None and spec.get("pinned") and fold(here.split("/")[0]) in RESERVED:
            raise LayoutError("%s: a pinned path may not claim the reserved name %s" % (address, here.split("/")[0]))
        template = here
        if shape == "collection":
            entry = spec["entry"]
            _relative(entry, address)
            template = here + "/" + entry
        elif shape == "each":
            each = spec["each"]
            if not isinstance(each, str) or "/" in each or not PARAM.search(each):
                raise LayoutError("%s: each is one segment naming a parameter, such as {run}" % address)
            template = here + "/" + each
        for name in PARAM.findall(template):
            if name == MACHINE:
                own.setdefault(MACHINE, re.compile("(?:%s)" % MACHINE_PATTERN))
            elif name not in own:
                raise LayoutError("%s: parameter {%s} has no pattern in params" % (address, name))
        for segment in _segments(template):
            found = list(PARAM.finditer(segment))
            for a, b in zip(found, found[1:]):
                sep = segment[a.end():b.start()]
                if not sep or own[a.group(1)].fullmatch(sep[0]) or own[a.group(1)].search(sep[0]):
                    raise LayoutError("%s: {%s} and {%s} need a separator {%s} cannot match"
                                      % (address, a.group(1), b.group(1), a.group(1)))
        node = Node(address, spec, place, section, template if shape != "group" else ((path and here) or None),
                    own, shape, parent)
        node.dir = here if shape in ("collection", "each", "tree") else None
        self.nodes[address] = node
        if parent is not None:
            parent.children.append(node)
        if shape in ("group", "each"):
            self._group(spec, address, place, section, template if shape == "each" else here, own, node)

    def _check_ownership(self):
        leaves = [n for n in self.nodes.values() if n.shape != "group"]
        for n in leaves:
            for m in leaves:
                if n is m or n.place != m.place:
                    continue
                if self._ancestor(n, m):
                    continue
                if n.exclusive and _inside(m.template, n.dir, m.params, n.params):
                    raise LayoutError("%s claims a path inside %s, which owns its directory" % (m.address, n.address))
                if (n.shape == "file" and m.shape == "file" and len(_segments(n.template)) == len(_segments(m.template))
                        and _inside(n.template, m.template, n.params, m.params) and n.address < m.address):
                    raise LayoutError("%s and %s can name the same file" % (n.address, m.address))
        reserved = [".gitignore", ".gitattributes", ".companion", ".skill-config.json", "README.md"]
        reserved += ["automation/tasks.local.json"] if "automation" in self.optional else []
        for n in leaves:
            if n.place == "companion" and any(_inside(r, n.template, {}, n.params) or _inside(n.template, r, n.params, {})
                                              for r in reserved):
                raise LayoutError("%s claims a reserved skeleton path" % n.address)

    @staticmethod
    def _ancestor(a, b):
        p = b.parent
        while p is not None:
            if p is a:
                return True
            p = p.parent
        return False

    # --- roots ----------------------------------------------------------------------------------
    def node(self, address):
        try:
            return self.nodes[address]
        except KeyError:
            raise LayoutError("unknown address %s in %s's layout" % (address, self.skill)) from None

    def companion_root(self, required=True):
        if self.companion is None:
            self.companion = resolve_companion(self.skill, self.source_root, self._companion_arg, self.environ)
        if self.companion is None and required:
            raise LayoutError("%s has no companion: set %s or clone the private %s-config beside the repository"
                              % (self.skill, config_env(self.skill), self.skill))
        return self.companion

    def local_root(self):
        base = self.environ.get("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), ".local", "state")
        return Path(base) / "skill-local" / ("%s-%s" % (self.skill, id8(self.companion_root())))

    def place_root(self, place, check=True):
        if place == "companion":
            return self.companion_root()
        if place == "local":
            return self.local_root()
        branch = place.split(":", 1)[1]
        root = self.companion_root() / ".git" / branch
        if check:
            check_branch(self.companion_root(), branch)
        return root

    # --- addressing -----------------------------------------------------------------------------
    def _bind(self, node, params, write):
        params = dict(params)
        if MACHINE in node.names():
            if write:
                mine = (self.environ.get(MACHINE_ENV) or "").strip().lower()
                if not mine:
                    raise LayoutError("%s: %s is unset; a lane write needs this machine's id" % (node.address, MACHINE_ENV))
                if params.get(MACHINE, mine) != mine:
                    raise LayoutError("%s: writes go to this machine's lane %s only" % (node.address, mine))
                params[MACHINE] = mine
        values = {}
        for name in node.names():
            if name not in params:
                raise LayoutError("%s: parameter %s is required" % (node.address, name))
            value = str(params.pop(name))
            if (not node.params[name].fullmatch(value) or DEVICE.match(value)
                    or value in (".", "..") or "/" in value or "\\" in value):
                raise LayoutError("%s: %s=%r does not match its pattern" % (node.address, name, value))
            values[name] = value
        if params:
            raise LayoutError("%s: unknown parameters %s" % (node.address, ", ".join(sorted(params))))
        return PARAM.sub(lambda m: values[m.group(1)], node.template)

    def relative(self, address, sub=None, **params):
        """(place, relative POSIX path) for an address, with no disk access."""
        node = self.node(address)
        if node.template is None:
            raise LayoutError("%s is a group without a path" % address)
        rel = self._bind(node, params, write=False)
        if sub is not None:
            if node.shape not in ("tree", "each") and not (node.shape == "group" and node.template):
                raise LayoutError("%s: sub applies to a tree, a unit or a group directory" % address)
            rel = rel + "/" + _relative(str(sub).replace("\\", "/"), address)
        return node.place, rel

    def path(self, address, sub=None, **params):
        place, rel = self.relative(address, sub, **params)
        return self.place_root(place, check=False) / rel

    def _inside_root(self, place, path):
        root = os.path.realpath(self.place_root(place, check=False))
        real = os.path.realpath(path)
        if os.path.normcase(real) != os.path.normcase(root) and not os.path.normcase(real).startswith(
                os.path.normcase(root) + os.sep):
            raise LayoutError("%s resolves outside its root through a link" % path)
        return path

    def read_path(self, address, sub=None, **params):
        """The Path when the file exists; None when it or the companion is absent."""
        node = self.node(address)
        if self.companion_root(required=False) is None:
            return None
        place, rel = self.relative(address, sub, **params)
        root = self.place_root(place)
        path = self._inside_root(place, root / rel)
        return path if path.exists() else None

    def write_path(self, address, sub=None, **params):
        node = self.node(address)
        if node.writer != "skill":
            raise LayoutError("%s is written by the %s, never by the skill" % (address, node.writer))
        if node.shape == "group" and not node.template:
            raise LayoutError("%s is a group without a path" % address)
        rel = self._bind(node, params, write=True)
        if sub is not None:
            if node.shape not in ("tree", "each") and not (node.shape == "group" and node.template):
                raise LayoutError("%s: sub applies to a tree, a unit or a group directory" % address)
            rel = rel + "/" + _relative(str(sub).replace("\\", "/"), address)
        root = self.place_root(node.place)
        path = root / rel
        target = path if node.shape in ("each", "group", "tree") and sub is None else path.parent
        target.mkdir(parents=True, exist_ok=True)
        return self._inside_root(node.place, path)

    def entries(self, address):
        """Yield (Path, params) for every existing entry of a collection, unit of an each-group or file of a tree."""
        node = self.node(address)
        if node.shape not in ("collection", "each", "tree"):
            raise LayoutError("%s is not a collection, each-group or tree" % address)
        if self.companion_root(required=False) is None:
            return
        root = self.place_root(node.place)
        if node.shape == "tree":
            base = root / node.template
            for dirpath, dirs, files in os.walk(base):
                dirs[:] = sorted(d for d in dirs if fold(d) != ".git")
                for name in sorted(files):
                    p = Path(dirpath) / name
                    yield p, {"sub": p.relative_to(base).as_posix()}
            return
        fixed = _segments(node.template)
        depth = next((i for i, s in enumerate(fixed) if PARAM.search(s)), len(fixed))
        base = root.joinpath(*fixed[:depth])
        rx = _template_regex(node.template, node.params)
        want_dir = node.shape == "each"
        for dirpath, dirs, files in os.walk(base):
            dirs.sort()
            here = Path(dirpath)
            level = len(here.relative_to(root).parts)
            names = (dirs if want_dir else sorted(files))
            for name in list(names):
                p = here / name
                m = rx.match(p.relative_to(root).as_posix())
                if m:
                    yield p, {k: v for k, v in m.groupdict().items() if v is not None}
            if level + 1 >= len(fixed):
                dirs[:] = []

    def owner(self, path):
        """(address, params, rest) of the node that owns an absolute path, or None."""
        path = Path(os.path.abspath(path))
        best = None
        for node in self.nodes.values():
            if node.shape == "group" or node.template is None:
                continue
            try:
                root = Path(os.path.abspath(self.place_root(node.place, check=False)))
                rel = path.relative_to(root).as_posix()
            except (ValueError, LayoutError):
                continue
            rx = _template_regex(node.template, node.params, prefix=node.shape in ("tree", "each"))
            m = rx.match(rel)
            if not m:
                continue
            groups = {k: v for k, v in m.groupdict().items() if v is not None and k != "_rest"}
            rest = m.groupdict().get("_rest")
            if node.shape == "each" and rest is not None:
                continue  # a part of the unit is owned by a child, or by nobody
            score = (len(_segments(node.template)), node.shape != "tree")
            if best is None or score > best[0]:
                best = (score, (node.address, groups, rest if node.shape == "tree" else None))
        return best[1] if best else None

    # --- views ------------------------------------------------------------------------------------
    def walk(self):
        """Yield (depth, address or section label, Node or None) in declaration order, for renderers."""
        def visit(nodes, depth):
            for n in nodes:
                yield depth, n.address, n
                yield from visit(n.children, depth + 1)
        tops = [n for n in self.nodes.values() if n.parent is None]
        for place in ["companion:" + s for s in SECTIONS] + ["branch:" + b for b in (self.value.get("branches") or {})] + ["local"]:
            members = [n for n in tops if (("companion:" + n.section) if n.place == "companion" else n.place) == place]
            if members:
                yield 0, place, None
                yield from visit(members, 1)

    def gitignore_lines(self):
        """Lines appended after a transient ignore set: companion trees are opaque data, so their
        contents are re-included (a log kept as evidence is data); then secrets with track local."""
        # The directory itself first: Git never re-includes a file whose parent directory a
        # transient rule such as scratch/ excluded.
        out = [line for n in self.nodes.values()
               if n.place == "companion" and n.shape == "tree" and n.section != "secrets"
               for line in ("!/%s/" % PARAM.sub("*", n.template), "!/%s/**" % PARAM.sub("*", n.template))]
        for n in self.nodes.values():
            if n.section == "secrets" and n.track == "local" and n.template:
                out.append("/" + PARAM.sub("*", n.dir) + "/" if n.exclusive else "/" + PARAM.sub("*", n.template))
        return out


def config_env(skill):
    return skill.upper().replace("-", "_") + "_CONFIG"


def data_env(skill):
    return skill.upper().replace("-", "_") + "_DATA_DIR"


def id8(root):
    return hashlib.sha256(os.path.normcase(os.path.realpath(str(root))).encode("utf-8")).hexdigest()[:8]


def resolve_companion(skill, source_root, explicit=None, environ=None):
    """explicit, then <SKILL>_CONFIG, then the proven sibling; <SKILL>_DATA_DIR is refused."""
    environ = os.environ if environ is None else environ
    if explicit:
        p = Path(os.path.expanduser(str(explicit)))
        if not p.is_dir():
            raise LayoutError("companion %s does not exist" % p)
        return Path(os.path.realpath(p))
    if environ.get(data_env(skill)):
        raise LayoutError("%s is retired for skills with layout.json; rename it to %s and point it at the "
                          "companion root" % (data_env(skill), config_env(skill)))
    if source_root is None:
        raise LayoutError("source_root is required to find %s's companion" % skill)
    from importlib import import_module
    try:
        datadir = import_module("fleet_guards._tools.datadir")
    except ImportError:
        import sys
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        datadir = import_module("datadir")
    pointer = environ.get(config_env(skill))
    saved = {k: os.environ.get(k) for k in (config_env(skill), data_env(skill))}
    try:
        for k in saved:
            os.environ.pop(k, None)
        if pointer:
            os.environ[config_env(skill)] = pointer
        found = datadir.resolve_config_root(skill, source_root=str(Path(source_root).resolve()))
    except (RuntimeError, OSError) as exc:
        raise LayoutError(str(exc)) from None
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    return found[0] if found else None


def check_branch(companion, branch):
    """The worktree <companion>/.git/<branch> exists, belongs to this companion and is on that branch."""
    root = Path(companion) / ".git" / branch
    marker = root / ".git"
    if not marker.is_file():
        raise BranchError("branch worktree %s is missing; materialize it with: git -C %s worktree add .git/%s %s"
                          % (root, companion, branch, branch))
    line = marker.read_text(encoding="utf-8", errors="replace").strip()
    gitdir = Path(line.split(":", 1)[1].strip()) if line.startswith("gitdir:") else None
    if gitdir is not None and not gitdir.is_absolute():
        gitdir = (root / gitdir).resolve()
    expected = (Path(companion) / ".git" / "worktrees").resolve()
    if gitdir is None or os.path.normcase(str(gitdir.resolve().parent)) != os.path.normcase(str(expected)):
        raise BranchError("%s is not a worktree of %s" % (root, companion))
    head = (gitdir / "HEAD").read_text(encoding="utf-8", errors="replace").strip()
    if head != "ref: refs/heads/" + branch:
        raise BranchError("%s is not on branch %s (%s)" % (root, branch, head))
    return root


def read_layout(source_root):
    path = Path(source_root) / LAYOUT
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise LayoutError("%s has no %s" % (source_root, LAYOUT)) from None
    except ValueError as exc:
        raise LayoutError("%s is not valid JSON: %s" % (path, exc)) from None


def load(source_root, companion=None, environ=None):
    """Compile <source_root>/layout.json. Refuses a repository that also has storage.contract.json."""
    root = Path(source_root)
    if not root.is_absolute():
        raise LayoutError("source_root must be absolute")
    if (root / "storage.contract.json").exists() and (root / LAYOUT).exists():
        raise LayoutError("%s has both layout.json and storage.contract.json; delete the contract when migrating"
                          % root)
    return Layout(read_layout(root), source_root=root.resolve(), companion=companion, environ=environ)


def compile_value(value):
    """Compile a layout object without a source repository (scaffolds and renderers)."""
    return Layout(value)
