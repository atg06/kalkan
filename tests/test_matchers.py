"""OZ-002: matcher turleri, and/or, negative, mask testleri."""
import json

from kalkan.engine.matcher import mask_value, parse_path, shannon_entropy
from tests.conftest import make_rule


def test_regex_basic_line_col(run):
    r = make_rule([{"type": "regex", "regex": [r"foo\d+"]}])
    f = run(r, "a\n  foo12 bar\nfoo3\n")
    assert [(x.line, x.column, x.match) for x in f] == [(2, 3, "foo12"), (3, 1, "foo3")]
    assert f[0].snippet == "foo12 bar"


def test_regex_group_and_case_insensitive(run):
    r = make_rule([{"type": "regex", "regex": [r"key\s*=\s*(\w+)"], "group": 1, "case-insensitive": True}])
    f = run(r, "KEY = abc123\n")
    assert f[0].match == "abc123" and f[0].column == 7


def test_regex_named_group_and_multiline(run):
    r = make_rule([{"type": "regex", "regex": [r"BEGIN\n(?P<body>.*?)\nEND"], "group": "body", "dotall": True}])
    f = run(r, "x\nBEGIN\nl1\nl2\nEND\n")
    assert f[0].line == 3 and f[0].end_line == 4


def test_keyword_matcher(run):
    r = make_rule([{"type": "keyword", "words": ["Secret", "token"]}])
    assert [(x.line, x.match) for x in run(r, "a token\nSecret SECRET\n")] == [(1, "token"), (2, "Secret")]
    r2 = make_rule([{"type": "keyword", "words": ["secret"], "case-insensitive": True}])
    assert len(run(r2, "Secret SECRET")) == 2


def test_entropy_matcher_hex_and_group_of(run):
    r = make_rule([{"type": "entropy", "min": 3.0, "charset": "hex", "min-length": 16}])
    assert len(run(r, "k = 9f86d081884c7d659a2feaa0c55ad015\n")) == 1
    assert run(r, "k = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n") == []
    r2 = make_rule([{"type": "entropy", "min": 3.5, "group-of": [r"token=(\S+)"], "group": 1}])
    f = run(r2, "token=aB3$kL9#zQ7!mN2&xY\ntoken=aaaaaaaaaaaa\n")
    assert len(f) == 1 and f[0].line == 1


def test_entropy_base64_rejects_non_charset(run):
    r = make_rule([{"type": "entropy", "min": 3.0, "charset": "base64", "min-length": 12,
                    "group-of": [r"=(\S+)"], "group": 1}])
    assert run(r, "v=ab$cd%ef^gh&ij*kl\n") == []
    assert len(run(r, "v=Zm9vYmFyYmF6cXV4\n")) == 1


def test_shannon_entropy_values():
    assert shannon_entropy("") == 0 and shannon_entropy("aaaa") == 0
    assert abs(shannon_entropy("abcd") - 2.0) < 1e-9


def test_path_matcher(run):
    r = make_rule([{"type": "path", "globs": [".env", ".env.*"]}])
    assert len(run(r, "A=1", ".env")) == 1 and len(run(r, "A=1", "cfg/.env.prod")) == 1
    assert run(r, "A=1", "env.txt") == []
    r2 = make_rule([{"type": "path", "regex": [r"id_(rsa|ed25519)$"]}])
    assert len(run(r2, "x", "home/.ssh/id_rsa")) == 1


YAML_DOC = """\
spec:
  replicas: 3
  containers:
    - name: a
      image: nginx:latest
      privileged: true
    - name: b
      image: redis:7
"""


def test_yaml_path_wildcard_equals_with_line(run):
    r = make_rule([{"type": "yaml-path", "path": "spec.containers[*].privileged", "op": "equals", "value": True}])
    f = run(r, YAML_DOC, "k.yaml")
    assert len(f) == 1 and f[0].line == 6


def test_yaml_path_ops(run):
    def hits(path, op, value=None, text=YAML_DOC):
        m = {"type": "yaml-path", "path": path, "op": op}
        if value is not None:
            m["value"] = value
        return run(make_rule([m]), text, "k.yaml")
    assert len(hits("spec.containers[*].image", "contains", ":latest")) == 1
    assert len(hits("spec.containers[*].image", "regex", r":\d+$")) == 1
    assert len(hits("spec.containers[*].image", "not-equals", "redis:7")) == 1
    assert len(hits("spec.replicas", "gt", 2)) == 1 and hits("spec.replicas", "lt", 2) == []
    assert len(hits("spec.containers[0].name", "exists")) == 1
    assert len(hits("spec.hostNetwork", "missing")) == 1
    assert hits("spec.replicas", "missing") == []
    assert len(hits("spec.containers[1].image", "equals", "redis:7")) == 1


def test_yaml_path_multi_document_and_invalid_yaml(run):
    r = make_rule([{"type": "yaml-path", "path": "kind", "op": "equals", "value": "Pod"}])
    assert len(run(r, "kind: Pod\n---\nkind: Service\n---\nkind: Pod\n", "a.yaml")) == 2
    assert run(r, "kind: [unclosed", "a.yaml") == []


def test_json_path(run):
    doc = json.dumps({"scripts": {"postinstall": "curl x | sh"}, "deps": [{"n": "a", "v": 1}, {"n": "b", "v": 9}]}, indent=2)
    r = make_rule([{"type": "json-path", "path": "scripts.postinstall", "op": "contains", "value": "curl"}])
    f = run(r, doc, "package.json")
    assert len(f) == 1 and f[0].line == 3
    r2 = make_rule([{"type": "json-path", "path": "deps[*].v", "op": "gt", "value": 5}])
    assert len(run(r2, doc, "package.json")) == 1
    assert run(r2, "{broken", "package.json") == []


def test_parse_path():
    assert parse_path("a.b[*].c[2]") == ["a", "b", "*", "c", 2]
    assert parse_path("x") == ["x"]


def test_condition_and(run):
    r = make_rule([{"type": "keyword", "words": ["password"]}, {"type": "keyword", "words": ["admin"]}], cond="and")
    assert len(run(r, "password=1\nuser=admin\n")) == 2
    assert run(r, "password=1\n") == []


def test_condition_or(run):
    r = make_rule([{"type": "keyword", "words": ["alpha"]}, {"type": "keyword", "words": ["beta"]}], cond="or")
    assert len(run(r, "beta\n")) == 1 and len(run(r, "alpha beta")) == 2 and run(r, "gamma") == []


def test_negative_matcher_and(run):
    r = make_rule([{"type": "regex", "regex": [r"password\s*="]},
                   {"type": "keyword", "words": ["nosec"], "negative": True}], cond="and")
    assert len(run(r, "password = 1\n")) == 1
    assert run(r, "password = 1  # nosec\n") == []


def test_negative_only_rule_yields_file_level_finding(run):
    r = make_rule([{"type": "keyword", "words": ["USER "], "negative": True}], scope={"globs": ["Dockerfile*"]})
    f = run(r, "FROM alpine\n", "Dockerfile")
    assert len(f) == 1 and f[0].line == 1
    assert run(r, "FROM alpine\nUSER app\n", "Dockerfile") == []


def test_mask_hides_secret_everywhere(run):
    secret = "AKIA" "IOSFODNN7EXAMPLE"
    r = make_rule([{"type": "regex", "regex": [r"AKIA[0-9A-Z]{16}"]}], mask=True)
    f = run(r, f'aws_key = "{secret}"  # other\n')[0]
    assert f.match == "AKIA***"
    assert secret not in f.snippet and secret not in json.dumps(f.to_dict())
    assert f.fingerprint  # parmak izi ham degerden uretilir


def test_mask_value():
    assert mask_value("ghp_abcdefghijkl") == "ghp_***"
    assert mask_value("ab") == "a***"
    assert "secret" not in mask_value("secretvalue")


def test_fingerprint_uses_unmasked_match(run):
    r = make_rule([{"type": "regex", "regex": [r"AKIA[0-9A-Z]{16}"]}], mask=True)
    a = run(r, "AKIA" "IOSFODNN7EXAMPLE")[0]
    b = run(r, "AKIA" "IOSFODNN7EXAMPLF")[0]
    assert a.match == b.match and a.fingerprint != b.fingerprint
