"""OZ-005: IaC ayristirici testleri (cok belgeli YAML, HCL ic ice blok, Dockerfile satir birlestirme)."""
from kalkan.engine.context import FileContext
from kalkan.engine.loader import load_rules
from kalkan.engine.scanner import scan_text
from kalkan.plugins.iac_common import iter_k8s_objects, yaml_documents
from kalkan.plugins.iac_docker import parse_dockerfile, stages
from kalkan.plugins.iac_hcl import Expr, parse_hcl, parse_value, resources


# -- Dockerfile ----------------------------------------------------------------
def test_dockerfile_line_continuation_and_comments():
    text = (
        "FROM python:3.12 AS b\n"
        "# yorum\n"
        "RUN apt-get update \\\n"
        "  # araya yorum\n"
        "  && apt-get install -y curl \\\n"
        "     git\n"
        "USER 1000\n"
    )
    ins = parse_dockerfile(text)
    assert [i.cmd for i in ins] == ["FROM", "RUN", "USER"]
    run = ins[1]
    assert run.args == "apt-get update && apt-get install -y curl git"
    assert (run.line, run.end_line) == (3, 6)
    assert ins[2].line == 7


def test_dockerfile_escape_directive_and_heredoc_and_stages():
    text = "# escape=`\nFROM mcr.microsoft.com/windows AS w\nRUN echo a `\n  b\nFROM w\nRUN <<EOF\nsudo make\nEOF\n"
    ins = parse_dockerfile(text)
    assert ins[1].args == "echo a b"
    assert "sudo make" in ins[-1].args
    sts = stages(ins)
    assert [s.image for s in sts] == ["mcr.microsoft.com/windows", "w"]
    assert sts[0].alias == "w"


def test_dockerfile_multiline_rule_reports_start_line():
    rules = [r for r in load_rules() if r.id == "IAC-DOCKER-005"]
    text = "FROM debian:12\nRUN apt-get update \\\n && apt-get install -y \\\n    git\n"
    res = scan_text(text, "Dockerfile", rules)
    assert [f.line for f in res] == [2]


# -- YAML ----------------------------------------------------------------------
def test_multi_document_yaml_lines_and_kinds():
    text = (
        "apiVersion: v1\nkind: Service\nmetadata:\n  name: s\n"
        "---\n"
        "# bos belge asagida\n"
        "---\n"
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: d\n  namespace: default\n"
    )
    ctx = FileContext("m.yaml", text)
    assert len(yaml_documents(ctx)) == 3  # bos belge dahil; nesne olmayanlar iter_k8s_objects ile elenir
    objs = list(iter_k8s_objects(ctx))
    assert [o[1]["kind"] for o in objs] == ["Service", "Deployment"]
    rules = [r for r in load_rules() if r.id == "IAC-K8S-012"]
    res = scan_text(text, "m.yaml", rules)
    assert [f.line for f in res] == [12]


def test_k8s_list_kind_is_flattened():
    text = ("apiVersion: v1\nkind: List\nitems:\n  - apiVersion: v1\n    kind: Secret\n"
            "    metadata: {name: a, namespace: x}\n    stringData:\n      k: value123\n")
    rules = [r for r in load_rules() if r.id == "IAC-K8S-013"]
    res = scan_text(text, "l.yaml", rules)
    assert [f.line for f in res] == [8]


def test_gha_on_key_and_block_scalar_lines():
    text = (
        "on:\n  pull_request:\njobs:\n  a:\n    runs-on: x\n    steps:\n"
        "      - run: |\n          echo ok\n          echo ${{ github.event.issue.title }}\n"
    )
    rules = [r for r in load_rules() if r.id == "IAC-GHA-002"]
    res = scan_text(text, ".github/workflows/x.yml", rules)
    assert [f.line for f in res] == [9]


# -- HCL -----------------------------------------------------------------------
HCL = '''
# yorum
terraform {
  required_version = ">= 1.5"
}

/* blok yorum
   resource "aws_fake" "x" {} */
resource "aws_security_group" "web" {
  name = "web-${var.env}"
  tags = {
    Name = "web"
    Env  = "prod" // satir sonu yorumu
  }

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [
      "10.0.0.0/8",
      "0.0.0.0/0", # her yer
    ]
  }

  dynamic "ingress" {
    for_each = var.ports
    content {
      from_port = ingress.value
    }
  }
}

resource "aws_iam_policy" "p" {
  policy = <<-EOT
    {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
  EOT
  enabled = true
}
data "aws_caller_identity" "me" {}
resource "aws_s3_bucket" "one" { bucket = "b" }
'''


def test_hcl_nested_blocks_and_attrs():
    root = parse_hcl(HCL)
    res = list(resources(root))
    assert [(r.labels[0], r.labels[1]) for r in res] == [
        ("aws_security_group", "web"), ("aws_iam_policy", "p"), ("aws_s3_bucket", "one")]
    sg = res[0]
    assert sg.line == 9 and sg.end_line == 32
    assert isinstance(sg.val("name"), Expr)  # interpolasyonlu dizge cozulmez
    assert sg.val("tags") == {"Name": "web", "Env": "prod"}
    ing = sg.sub("ingress")
    assert len(ing) == 2  # duz + dynamic content
    assert ing[0].val("from_port") == 22
    assert ing[0].val("cidr_blocks") == ["10.0.0.0/8", "0.0.0.0/0"]
    assert ing[0].attr("cidr_blocks").line == 20
    assert [b.type for b in root.blocks][0] == "terraform"
    assert root.blocks[0].val("required_version") == ">= 1.5"


def test_hcl_heredoc_and_single_line_block():
    root = parse_hcl(HCL)
    pol = list(resources(root, "aws_iam_policy"))[0]
    assert '"Action": "*"' in pol.attr("policy").raw
    assert pol.val("enabled") is True  # heredoc sonrasi atama kaybolmaz
    one = list(resources(root, "aws_s3_bucket"))[0]
    assert one.val("bucket") == "b"


def test_hcl_parse_value_types_and_robustness():
    assert parse_value("true") is True and parse_value("42") == 42 and parse_value('"a"') == "a"
    assert parse_value('["a", 1, false]') == ["a", 1, False]
    assert isinstance(parse_value("var.x"), Expr)
    assert parse_value("{ a = 1, b = \"x\" }") == {"a": 1, "b": "x"}
    parse_hcl('resource "a" "b" {\n  x = [\n')  # bozuk girdi istisna firlatmaz
    parse_hcl("}}}\n???\nresource {")


def test_terraform_rule_on_nested_hcl():
    rules = [r for r in load_rules() if r.id == "IAC-TF-004"]
    res = scan_text(HCL, "main.tf", rules)
    assert [f.line for f in res] == [20]
