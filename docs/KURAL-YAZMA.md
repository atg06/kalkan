# Kural yazma rehberi

Bu belge bir KALKAN kuralının tam şemasını, tüm matcher türlerini, Python check yazımını, fixture düzenini ve kuralları doğrulama komutlarını anlatır. Kurallar YAML'dır; kod yazmadan çoğu tespit yapılabilir. Yalnızca çok-dosyalı ya da yapısal mantık gereken durumlarda Python check kullanılır.

## 1. Dosya yerleşimi

| Yer | Ne zaman |
|---|---|
| `kalkan/rules/<kategori>/<ad>.yaml` | Yerleşik kural (kategori: `secrets`, `iac`, `config`, `deps`) |
| `<dizin>/*.yaml` + `kalkan scan --rules-dir <dizin>` | Kendi kural setiniz |
| `kalkan/plugins/<ad>.py` | Python check (yalnızca paket içinde kayıt edilir) |

Bir YAML dosyasında tek kural (mapping), `---` ile ayrılmış birden çok belge veya `rules:` altında liste olabilir. `category` yazılmazsa dizin adı kullanılır.

## 2. Kural şeması, alan alan

```yaml
id: SEC-AWS-001                    # zorunlu. BUYUK-HARF-TIRE; regex: ^[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+$
category: secrets                  # secrets|iac|config|deps; yazılmazsa dizin adı
info:
  name: "AWS erişim anahtarı kimliği (AKIA/ASIA)"   # zorunlu, boş olamaz. Tırnak: ': ' içeriyorsa
  severity: high                   # zorunlu: info|low|medium|high|critical
  description: "..."               # bulgunun ne anlama geldiği
  remediation: "..."               # nasıl düzeltileceği (terminal ve SARIF'te gösterilir)
  references: [https://...]        # isteğe bağlı; ilk referans SARIF helpUri olur
  tags: [aws, cloud]               # --enable-only ve rapor filtresi için
  cwe: [CWE-798]                   # isteğe bağlı
  author: "..."                    # isteğe bağlı
scope:
  globs: ["*.py", ".env*"]         # boşsa tüm dosyalar; her derinlikte eşleşir (K-008)
  exclude: ["**/vendor/**"]        # globs/languages birleşiminden çıkarılır
  languages: [python, yaml]        # LANGUAGE_GLOBS tablosu; globs ile birleşim alınır
mask: true                         # bulgu değerini ilk 4 karakter + *** yapar
matchers-condition: or             # or (varsayılan) | and
matchers:
  - type: regex
    regex: ['\b(AKIA[0-9A-Z]{16})\b']
    group: 1
```

Üst düzey anahtarlar dışında yazılan her alan `KuralHatasi` üretir (ör. `bilinmeyen alan`). Hata mesajı dosya, kural kimliği ve alan yolunu verir.

### 2.1 Alanların anlamı

- **`id`**: Kural kimliği benzersiz olmalıdır. Aynı kimlik iki kuralda varsa `rules validate` hata verir. Kimlik öneki modülü belirler (`SEC-`, `IAC-`, `CFG-`, `DEP-`).
- **`info.severity`**: `--severity` ve `--fail-on` eşiklerinde kullanılır. Kural için sabit siddet; python check bulgu başına siddet verebilir.
- **`info.remediation`**: `kalkan explain` çıktısında "Duzeltme" bölümü olarak yer alır.
- **`scope.globs`**: Dosya yolu (tarama köküne göreli) bu desenlerden biriyle eşleşirse kural çalışır. Desen yalnızca dosya adıysa her derinlikte eşleşir (`Dockerfile`, `*.tf`).
- **`scope.exclude`**: Eşleşen dosyalar kapsam dışıdır.
- **`scope.languages`**: `python`, `javascript`, `typescript`, `go`, `java`, `ruby`, `php`, `shell`, `yaml`, `json`, `toml`, `terraform`, `dockerfile`, `xml`, `ini`, `markdown` değerlerini kabul eder. Her biri bir glob kümesine açılır.
- **`mask`**: `true` ise bulgunun `match` ve `snippet` alanlarında değer maskelenir. `secrets` kategorisindeki kurallar her zaman maskelenir; sır benzeri her yeni kuralda `mask: true` yazın.
- **`matchers-condition`**: `or` ile en az bir matcher, `and` ile hepsi sağlanmalıdır (ayrıntı §3.2).

## 3. Matcher türleri

Her matcher `type` alanı taşır. Tüm matcher'larda `negative: true` yazılabilir (§3.2).

Desteklenen türler: `regex`, `keyword`, `entropy`, `path`, `yaml-path`, `json-path`. Bilinmeyen tür `KuralHatasi` verir.

### 3.1 Matcher ayrıntıları

**regex**: Bir veya birden çok desen. Her eşleşme bir bulgu olur.

```yaml
- type: regex
  regex:
    - '^[ \t]*PermitRootLogin[ \t]+yes\b'
    - '\bDEBUG\s*=\s*True\b'
  group: 0                    # 0 = tüm eşleşme; sayı ya da (?P<ad>...) adı
  case-insensitive: true      # isteğe bağlı
  dotall: false               # isteğe bağlı; . satır sonunu da kapsar
```

`group` yalnızca bulgu konumunu ve değerini belirler; eşleşme boş grupsa atlanır. Geçersiz regex ve var olmayan grup numarası/adı yükleme anında hata verir.

**keyword**: Düz metin aranır; her geçiş bir bulgudur.

```yaml
- type: keyword
  words: [TODO, FIXME]
  case-insensitive: false
```

**entropy**: Aday dizgiler (regex ile ya da varsayılan desenle) bulunur ve Shannon entropisi `min` değerine ulaşan veya aşan olanlar bulgu olur.

```yaml
- type: entropy
  min: 3.3                    # 0 < min <= 8, bit/karakter
  min-length: 8               # varsayılan 8
  charset: any                # hex | base64 | any
  group-of:                   # isteğe bağlı: aday bu regex'lerin grubu olur
    - '(?i)password\s*=\s*"([^"]{8,64})"'
  group: 1                    # group-of ile birlikte
```

`group-of` verilmezse aday dizgiler `charset`'e göre varsayılan desenlerle bulunur (hex en az 16, base64 en az 16, any en az 16 karakter). `charset: hex` ya da `base64` seçilirse aday bu karakter kümesine uymak zorundadır.

**path**: Dosyanın yolu (satır değil, dosya düzeyi) desenle eşleşirse bulgu üretir. `globs` ya da `regex` (ya da ikisi) verilmelidir.

```yaml
- type: path
  regex: ['^\.env(?:\.(?:local|production|prod|staging|development|dev))?$']
```

Bu, yerleşik `CFG-ENV-001` kuralının yapısıdır: dosya adı nedeniyle bulgu, içerik taramasına gerek yoktur.

**yaml-path**: YAML belgesinde yol (`a.b[*].c[0]` sözdizimi) çözülür ve `op` ile değer karşılaştırılır. Satır numarası verir. Yerleşik kurallarda kullanılmaz; kendi IaC kurallarınız için uygundur.

**json-path**: Aynı sözdizimi, JSON belgeleri için. `package.json`, `.eslintrc.json` gibi dosyalarda kullanılır.

Yol operatörleri (`op`):

| op | Anlam | `value` |
|---|---|---|
| `exists` | Yol var | yasak |
| `missing` | Yol yok (belge başına, dosya düzeyinde bulgu) | yasak |
| `equals` / `not-equals` | Değer eşit / değil | zorunlu |
| `contains` | Metin içerir, liste/sözlükte öğe var | zorunlu |
| `regex` | Değer (metin/sayı) regex'e uyar | zorunlu (regex metni) |
| `gt` / `lt` | Sayısal karşılaştırma | zorunlu, sayı |

Örnek, `privileged` ayarı etkin pod'lar (bu örnek doğrulanmıştır):

```yaml
id: EXM-PODPRIV-001
category: iac
info:
  name: "Örnek: privileged konteyner"
  severity: high
  description: "Konteyner ayrıcalıklı modda çalışıyor."
  remediation: "securityContext.privileged değerini false yapın."
scope:
  globs: ["*.yaml", "*.yml"]
matchers-condition: and
matchers:
  - type: yaml-path
    path: "spec.containers[*].securityContext.privileged"
    op: equals
    value: true
  - type: yaml-path
    path: "spec.containers[*].securityContext.runAsNonRoot"
    op: exists
    negative: true            # runAsNonRoot hiç yoksa koşul sağlanır
```

JSON için örnek (`a.b` sayısı sıfırdan büyük):

```yaml
id: EXM-JSONB-001
info: {name: "Örnek: json-path", severity: low}
scope: {globs: ["*.json"]}
matchers:
  - type: json-path
    path: "a.b"
    op: gt
    value: 0
```

### 3.2 `negative`, `matchers-condition` ve dosya düzeyi bulgu

- `negative: true` olan matcher'ın koşulu "eşleşme YOK" olduğunda sağlanır. Eşleşme varsa koşul sağlanmaz.
- `or` (varsayılan): sağlanan herhangi bir pozitif matcher'ın eşleşmeleri rapor edilir.
- `and`: tüm matcher'lar sağlanmalıdır; yalnızca pozitif matcher'ların eşleşmeleri rapor edilir.
- Koşul sağlandı ama raporlanacak eşleşme yoksa (ör. yalnızca `negative` matcher'lar) kural tek bir **dosya düzeyi** bulgu üretir (satır 1).

Pratik kural: "X var ama Y yok" istiyorsanız `and` + `negative` kullanın.

### 3.3 Satır içi bastırma

Bir bulgu yalnızca o satırda ya da yorum satırının hemen altında (`#`, `//`, `/*` vb. ile başlayan tek başına yorum satırında) bastırılabilir:

```
password = "..."  # kalkan:ignore SEC-GEN-001
# kalkan:ignore SEC-GEN-001, IAC-DOCKER-006
ENV DB_PASSWORD=...
```

`# kalkan:ignore` (kimliksiz) o satırdaki tüm kuralları bastırır. Bastırılan bulgular `stats.findings_suppressed` sayacına eklenir.

## 4. Python check (`kind: python`)

Matcher ile ifade edilemeyen mantık (ör. Dockerfile'da birden çok satırın birlikte değerlendirilmesi, bağımlılık dosyası ayrıştırması) için kullanılır.

### 4.1 Check kodu

Yeni dosya `kalkan/plugins/<ad>.py` (paket içinde; plugins modülleri otomatik içe aktarılır):

```python
from kalkan.engine.context import FileContext, Hit
from kalkan.plugins import register_check


@register_check("docker_example_check")          # ad benzersiz olmalı
def check(ctx: FileContext, params: dict):        # veya check(ctx)
    hits = []
    for i, line in enumerate(ctx.lines, start=1):
        if line.strip().lower().startswith("maintainer "):
            hits.append(Hit(line=i, column=1, match=line.strip(), message="MAINTAINER kullanılıyor"))
    return hits
```

Kural dosyası:

```yaml
id: IAC-DOCKER-900
category: iac
info:
  name: "Dockerfile: MAINTAINER kullanılıyor"
  severity: low
  description: "MAINTAINER talimatı kullanımdan kaldırıldı."
  remediation: "LABEL maintainer=... kullanın."
kind: python
check: docker_example_check
params: {}
scope:
  globs: ["Dockerfile", "Dockerfile.*"]
```

Kurallar:
- `kind: python` kuralında `matchers` yazılamaz; `check` adı kayıtlı olmalıdır, değilse `kayitli olmayan python check` hatası verilir.
- `check` imzası `fn(ctx)` ya da `fn(ctx, params)` olabilir. Dönüş değeri `Hit` ya da `dict` listesidir.
- `FileContext` alanları: `relpath`, `name`, `suffix`, `text`, `lines`; yardımcılar: `hit_from_span(start, end)`, `file_hit()`, `line_text(n)`, `offset_to_linecol(o)`, `yaml_nodes` (satır işaretli), `yaml_docs` (safe_load_all), `json_data`.
- `Hit.match` **ham (maskesiz)** değer olmalıdır. Maskeleme ve parmak izi tarayıcıda yapılır.
- `Hit.severity` verilirse bu bulgu için kural siddetini ezer.
- Check bir hata fırlatırsa tarama durmaz; hata `stats.errors` içine yazılır.

Python check'in birim testi için gerçek kural akışı (fixture) kullanılır; §5 geçerlidir.

## 5. Fixture düzeni ve testler

Her kuralın test dizini `tests/<KURAL-ID>/` altında olmalıdır. Kural dosyasından yukarı doğru en fazla dört seviye aranır.

```
kalkan/rules/iac/tests/IAC-DOCKER-002/
    pos1/Dockerfile       # en az bir bulgu üretmeli
    pos2/Dockerfile
    neg1/Dockerfile       # hiç bulgu üretmemeli
    neg2/Dockerfile
```

- `pos*` ve `neg*` bir **dosya** ya da **dizin** olabilir. Dosya adı kuralın `scope`'uyla eşleşmelidir; belirli bir ad gerektiren kurallarda dizin formu kullanın: `pos1/Dockerfile`, `neg1/.github/workflows/ci.yml`.
- Her kural için en az bir `pos*` ve bir `neg*` gerekir. Fixture'ı olmayan kural `rules test`te başarısız sayılır (`--allow-missing` ile geçici olarak atlanabilir).
- Fixture'larda yalnızca **sahte** sır değerleri kullanın.
- Yerleşik kurallar dizinindeki fixture'lar (`rules/<kategori>/tests/`) varsayılan taramada dışarıda bırakılır. Bunları taramak için `--include-fixtures` bayrağı vardır.

Örnek custom kural seti (bu belge için doğrulanmıştır):

```
myrules/
    exm-podpriv.yaml
    tests/EXM-PODPRIV-001/
        pos1/pod.yaml
        neg1/pod.yaml
```

## 6. Doğrulama ve test komutları

```bash
kalkan rules validate                         # yerleşik kuralları doğrular
kalkan rules validate myrules/                # bir dizini doğrular
kalkan rules validate myrules/exm-podpriv.yaml

kalkan rules list                             # yüklenen kurallar (sayı dahil)
kalkan rules list --rules-dir myrules --no-builtin -f json

kalkan rules test                             # tüm kuralların fixture testleri
kalkan rules test --rule SEC-AWS-001 -v       # tek kural, ayrıntılı
kalkan rules test --rules-dir myrules --no-builtin --rule EXM-PODPRIV-001 -v
kalkan rules test --only-category iac --allow-missing
```

Çıkış kodları: `validate` geçersiz kuralda 2, `test` başarısız fixture'da 1 döner.

Gerçek bir tarama ile denemek için:

```bash
kalkan scan myrules/tests/EXM-PODPRIV-001 --rules-dir myrules --no-builtin --include-fixtures
kalkan explain SEC-AWS-001                    # yerleşik kuralın açıklaması ve maskeli pozitif örnek
```

Kendi kurallarınızı yerleşik kurallarla birlikte kullanmak için `--rules-dir` tekrarlanabilir; `--no-builtin` yerleşik seti devre dışı bırakır. `.kalkan.yaml` içindeki `rules-dir` de aynı işi yapar (yol yapılandırma dosyasına göre çözülür).

## 7. Yazım kontrol listesi

- [ ] `id` büyük harf ve tire biçiminde, benzersiz.
- [ ] `info.name` tırnak içinde (metinde `: ` varsa), `severity` geçerli.
- [ ] `remediation` somut bir düzeltme veriyor.
- [ ] `scope` gereğinden geniş değil.
- [ ] Sır benzeri kuralda `mask: true`.
- [ ] `matchers-condition` niyetle uyumlu (`or` / `and`).
- [ ] En az bir `pos*` ve bir `neg*` fixture; fixture'larda sahte değerler.
- [ ] `kalkan rules validate` ve `kalkan rules test --rule ID -v` geçiyor.
- [ ] Yeni kural için `CHANGELOG.md` girdisi.
