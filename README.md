# KALKAN

> Kodunuzdaki sırları, altyapı hatalarını ve riskli bağımlılıkları; ağa çıkmadan, kurallarla bulur.

**Lisans:** Apache-2.0 · **Python:** 3.11+ · **Yerleşik kural:** 140 · **Çevrimdışı:** evet · **Çıktı:** terminal, JSON, SARIF 2.1.0, Markdown, HTML

---

## Neden Kalkan?

Güvenlik taramasının çoğu ya bir bulut hizmetine dosya gönderir ya da kapalı kutu bir motor çalıştırır. Kalkan üç ilkeye dayanır:

- **Şeffaf kurallar.** Her kural düz bir YAML dosyasıdır: ne aradığı, neden önemli olduğu ve nasıl düzeltileceği açıkça yazılıdır. `kalkan explain` ile okunur, `kalkan rules test` ile sınanır.
- **Yerelde çalışır.** Dosyalarınız makinenizden çıkmaz. Ağ taraması, canlı token doğrulama ve uzaktan advisory indirme yoktur.
- **Gürültü yerine güven.** Sır kurallarının bulgu değerleri her çıktı formatında maskelenir. Baseline ile yalnızca yeni bulgular raporlanır; satır içi `kalkan:ignore` ile istisna tanımlanır.

Kalkan, Nuclei'nin şablon disiplinini ve Gitleaks, Trivy/Checkov, OSV, SARIF 2.1.0 ve CycloneDX 1.5 gibi açık standartların ruhunu savunma tarafına taşır. Exploit içermez ve hedef sistemlere istek göndermez.

## Özellikler

| Kategori | Kural sayısı | Kimlik öneki | Kapsam |
|---|---:|---|---|
| Sır (secret) | 53 | `SEC-*` | AWS, GCP, Azure, GitHub, GitLab, Slack, Stripe, OpenAI, Anthropic, JWT, özel anahtarlar, veritabanı bağlantı dizeleri, Shannon entropili genel parola ve anahtar kuralları |
| Altyapı (IaC) | 50 | `IAC-*` | Dockerfile, Kubernetes manifestleri, docker-compose, GitHub Actions, Terraform (basit HCL ayrıştırıcı ile) |
| Yapılandırma (config) | 30 | `CFG-*` | nginx, Apache, sshd, Redis, MongoDB, Django, Flask, Spring Boot, PHP, CORS, `.env` sızıntısı ve `.gitignore` boşlukları |
| Bağımlılık (deps) | 5 | `DEP-*` | Git/URL kaynaklı paketler, kilit dosyası eksikliği, sürümsüz pinleme, typosquatting şüphesi, bilinen zafiyetli paketler (yerel OSV advisory) |
| Tedarik zinciri | SBOM | — | CycloneDX 1.5 JSON üretimi, isteğe bağlı zafiyet eşleşmesi |
| Demo | 2 | `DEMO-*` | Örnek kurallar (hata ayıklama modu, TODO notu) |

Toplam 140 yerleşik kural (`kalkan rules list` ile doğrulanabilir). HTML ve Markdown raporlarında tarama sonucu için 0-100 güvenlik skoru ve A-F notu da hesaplanır.

## Kurulum

Gereksinim: Python 3.11 veya üstü.

```bash
git clone https://github.com/atg06/kalkan.git
cd kalkan
pip install -e .
kalkan version
```

Geliştirme bağımlılıklarıyla (testler dahil):

```bash
pip install -e ".[dev]"
pytest
```

## Hızlı başlangıç

```bash
kalkan init .                                   # örnek .kalkan.yaml ve .kalkanignore yazar
kalkan scan .                                   # terminal raporu
kalkan scan . --severity high                   # yalnızca high ve critical
kalkan scan . --only-category secrets           # yalnızca sır kuralları
kalkan scan . --format html --output rapor.html # tek dosyalık HTML raporu
kalkan scan . --fail-on high                    # high ve üstü varsa çıkış kodu 1
kalkan deps .                                   # yalnızca bağımlılık kuralları
kalkan scan . --advisory-db ./osv-dump           # kendi OSV dökümünüzle açık bağımlılık taraması
kalkan sbom . --output sbom.json                # CycloneDX 1.5 SBOM
kalkan explain SEC-AWS-001                      # kuralı açıklar, maskeli örnek gösterir
kalkan rules list                               # yerleşik kuralları listeler
```

## Çıktı formatları

`kalkan scan` komutu `--format` (`-f`) ile beş biçimde rapor üretir. `--output` (`-o`) verilirse rapor dosyaya yazılır.

| Biçim | Kullanım |
|---|---|
| `terminal` | Varsayılan. Renkli, siddete göre gruplu okunabilir çıktı |
| `json` | Makine tüketimi. Üst düzey anahtarlar: `tool`, `root`, `stats`, `summary`, `findings` |
| `sarif` | SARIF 2.1.0. GitHub code scanning ve diğer SARIF araçları |
| `markdown` | Pull request yorumu ya da wiki için |
| `html` | Tek dosya, koyu tema, filtrelenebilir rapor |

## CI örneği (GitHub Actions, SARIF yükleme)

`.github/workflows/kalkan.yml`:

```yaml
name: kalkan
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  kalkan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Kalkan kur
        run: pip install .
      - name: SARIF raporu uret
        run: kalkan scan . --format sarif --output kalkan.sarif
      - name: SARIF yukle (code scanning)
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: kalkan.sarif
      - name: Esik kontrolu
        run: kalkan scan . --fail-on high --quiet
```

SARIF yükleme adımı `if: always()` ile çalışır; böylece esik aşılsa bile bulgular code scanning'e gider. GitLab CI, pre-commit ve daha fazla ayrıntı için [docs/CI-ENTEGRASYONU.md](docs/CI-ENTEGRASYONU.md) dosyasına bakın.

## Baseline akışı

Eski bulguları kabul edip yalnızca yeni bulgularda başarısız olmak için:

```bash
kalkan baseline . --output .kalkan-baseline.json     # mevcut bulguları kaydeder
kalkan scan . --baseline .kalkan-baseline.json --fail-on high   # yalnızca yeni bulgular
```

Baseline dosyası yalnızca parmak izi, kural kimliği, dosya ve satır bilgisi tutar; sır veya kod parçası içermez. Parmak izi satır numarasından bağımsızdır, bu yüzden satır kaysa da bulgu bastırılmaya devam eder. `--baseline` otomatik kullanılmaz; her taramada açıkça verilmelidir.

Satır içi istisna için:

```python
password = "..."  # kalkan:ignore SEC-GEN-001
# kalkan:ignore SEC-GEN-001      <- yalnızca-yorum satırı, bir alt satırı bastırır
```

## .kalkan.yaml örneği

Tarama kökünde aranır (üst dizinlere bakılmaz). CLI bayrakları bu dosyayı ezer.

```yaml
severity: info          # raporlanacak en düşük siddet: info|low|medium|high|critical
fail-on: high           # bu siddet ve üstünde bulgu varsa çıkış kodu 1
format: terminal        # terminal|json|sarif|markdown|html
exclude:                # gitignore benzeri glob'lar
  - "docs/**"
  - "*.min.js"
disable-rules: []       # kapatılacak kural kimlikleri, örn. [DEMO-TODO-001]
# rules-dir:            # ek kural dizinleri (bu dosyaya göre göreli)
#   - custom-rules
```

Dosya dışlamaları için `.kalkanignore` de kullanılabilir (gitignore sözdizimi).

## Çıkış kodları

| Kod | Anlamı |
|---:|---|
| 0 | Temiz: `--fail-on` eşiği aşılmadı |
| 1 | Eşik aşıldı (`scan`, `deps`) ya da `rules test` başarısız |
| 2 | Kullanım hatası, geçersiz kural veya yapılandırma hatası |

## Mimari

```
            +---------------------+
 kalkan ->  |  cli.py / commands  |  scan, deps, sbom, baseline, rules, explain, init
            +----------+----------+
                       |
     +-----------------+------------------+
     |                                    |
+----v-----------+               +--------v---------+
| engine/loader  |  YAML kurallar| plugins/ (python |
| + rule schema  |<--------------| check'ler: IaC,  |
| (rules/**.yaml)|               | bagimlilik)      |
+----+-----------+               +------------------+
     |
+----v-----------+   +--------------+   +-----------------+
| walker         |-->| engine/      |-->| models: Finding |
| .gitignore,    |   | scanner      |   | fingerprint,    |
| ikili/boyut    |   | (paralel)    |   | maske           |
+----------------+   +------+-------+   +--------+--------+
                            |                    |
                  +---------v--------+   +-------v---------+
                  | deps/ (advisory, |   | baseline, score |
                  | sbom, typo)      |   +-------+---------+
                  +------------------+           |
                                        +--------v---------+
                                        | reporters/       |
                                        | terminal, json,  |
                                        | sarif, md, html  |
                                        +------------------+
```

Ayrıntılar: [docs/MIMARI.md](docs/MIMARI.md).

## Güvenlik ilkeleri

- **Çevrimdışı.** Kalkan kodunda ağ istemcisi yoktur; tarama yalnızca yerel dosyaları okur. Advisory veritabanı yerel OSV biçimindedir ve yerleşik kayıtlar yalnızca sahte `KALKAN-TEST-*` örnekleridir.
- **Sırlar maskeli.** Tüm sır kuralları (`secrets` kategorisi) ve `mask: true` işaretli kurallar bulgu değerini ilk 4 karakter ve `***` olarak gösterir. Baseline dosyası yalnızca parmak izi tutar; sır değeri saklamaz.
- **Exploit yok.** Kalkan hiçbir hedefe istek göndermez, token doğrulamaz, zafiyet kullanmaz. Yalnızca taradığınız dosyaları okur.
- **Kendi dosyalarınız.** Taramayı yalnızca sahibi olduğunuz ya da tarama yetkiniz olan dizinlerde çalıştırın.

## Katkı

1. Önce `pip install -e ".[dev]"` ve `pytest` ile testlerin geçtiğini doğrulayın.
2. Yeni kural için [docs/KURAL-YAZMA.md](docs/KURAL-YAZMA.md) dosyasındaki şemayı izleyin. Her kural için en az bir pozitif (`pos*`) ve bir negatif (`neg*`) fixture ekleyin.
3. Kuralı doğrulayın: `kalkan rules validate` ve `kalkan rules test --rule KURAL-ID -v`.
4. Değişikliği bir pull request olarak açın; yeni kural ve komutlar için `CHANGELOG.md` girdisi ekleyin.

Hata bildirimi ve güvenlik açığı bildirimi için issue açabilirsiniz. Gerçek bir sır ya da kişisel veri içeren örnekleri paylaşmayın; fixture'larda yalnızca sahte değerler kullanın.

Fixture ve demo dosyalarında token biçimli sahte değerler `<~>` işaretiyle bölünmüş saklanır (örn. `AKI<~>A...`); böylece depodaki hiçbir dosya tam bir token gibi görünmez. Kural testleri işareti otomatik temizler. Demo uygulamasını taramak için önce işaretsiz bir kopya üretin:

```
python -m kalkan.materialize examples/vulnerable-app /tmp/demo
kalkan scan /tmp/demo
```

Yeni bir fixture'a token biçimli değer koyarsanız, değerin ilk 3-4 karakterinden sonra `<~>` ekleyin.

## Lisans

Apache License 2.0. Tam metin: [LICENSE](LICENSE).

---

## English summary

**KALKAN** is an offline, rule-based security scanner for source code, infrastructure and dependencies. It ships 140 YAML rules across four areas (secrets: 53, infrastructure-as-code: 50, configuration: 30, dependencies: 5, plus 2 demo rules), a CycloneDX 1.5 SBOM generator, and terminal, JSON, SARIF 2.1.0, Markdown and HTML reporters. It never sends data over the network, masks secret values in its reports, and contains no exploit code.

```bash
pip install -e .
kalkan scan . --fail-on high
kalkan scan . --format sarif --output kalkan.sarif
```

Rules are plain YAML files with a test fixture per rule (`kalkan rules test`). Exit codes: 0 clean, 1 threshold exceeded, 2 usage or rule error. See [docs/KURAL-YAZMA.md](docs/KURAL-YAZMA.md) for writing rules and [docs/CI-ENTEGRASYONU.md](docs/CI-ENTEGRASYONU.md) for CI setup. License: Apache-2.0.
