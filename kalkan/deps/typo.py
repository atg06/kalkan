"""Typosquatting sezgisi: populer paket adlarina Levenshtein <= 1. (OZ-006) Yerel kucuk liste, ag yok."""
from __future__ import annotations

from kalkan.deps.parsers import GO, NPM, PYPI, normalize_pypi

POPULAR: dict[str, frozenset[str]] = {
    PYPI: frozenset("""requests urllib3 numpy pandas django flask boto3 botocore setuptools pip wheel certifi idna
        charset-normalizer six python-dateutil pyyaml cryptography pytest scipy matplotlib pillow jinja2 click sqlalchemy
        beautifulsoup4 lxml tensorflow torch scikit-learn fastapi pydantic aiohttp httpx openpyxl psycopg2 redis celery
        paramiko colorama tqdm rich attrs packaging typing-extensions werkzeug markupsafe jsonschema protobuf grpcio
        selenium opencv-python django-rest-framework gunicorn uvicorn pymongo mysqlclient tornado""".split()),
    NPM: frozenset("""express react react-dom lodash axios moment chalk commander debug request async underscore
        webpack babel-core typescript eslint jquery vue angular bluebird uuid yargs minimist mkdirp rimraf glob
        body-parser cors dotenv mongoose mysql redis socket.io jest mocha prettier next nodemon passport
        jsonwebtoken bcrypt cheerio colors inquirer rxjs tslib classnames prop-types core-js left-pad""".split()),
    GO: frozenset(),
}


def levenshtein_le1(a: str, b: str) -> bool:
    """a ile b arasinda duzenleme mesafesi tam olarak 1 mi (0 degil)."""
    if a == b:
        return False
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        return sum(x != y for x, y in zip(a, b)) == 1
    if la > lb:
        a, b = b, a
    i = 0
    while i < len(a) and a[i] == b[i]:
        i += 1
    return a[i:] == b[i + 1:]


def levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


MIN_LEN = 5


def find_typosquat(ecosystem: str, name: str) -> str | None:
    """`name` populer bir adin bir harf yakinindaysa o populer adi doner."""
    pop = POPULAR.get(ecosystem)
    if not pop:
        return None
    n = normalize_pypi(name) if ecosystem == PYPI else name.lower()
    if n in pop or len(n) < MIN_LEN or n.startswith("@"):
        return None
    for p in sorted(pop):
        if len(p) >= MIN_LEN and levenshtein_le1(n, p):
            return p
    return None
