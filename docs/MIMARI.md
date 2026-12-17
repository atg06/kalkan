# KALKAN mimarisi

Bu belge KALKAN'ın modüllerini, bir taramanın veri akışını ve genişletme noktalarını anlatır. Kural yazmanın ayrıntıları için [KURAL-YAZMA.md](KURAL-YAZMA.md) dosyasına bakın.

## 1. Tasarım ilkeleri

- **Kural verisi koddan ayrıdır.** Güvenlik tespitlerinin çoğu `kalkan/rules/**/*.yaml` içindedir. Kod yalnızca matcher türlerini çalıştırır.
- **Çekirdek sabittir, eklentiler dosya ekler.** Yeni kural, check, raporlayıcı veya komut için ortak dosyalar değiştirilmez; paket keşfi yeni modülü otomatik alır.
- **Çevrimdışı.** Paket içinde ağ istemcisi yoktur. Girdi yalnızca yerel dosya sistemidir.
- **Sırlar çıktıya ham girmez.** Maskeleme tarayıcıda, parmak izi ham değer üzerinden hesaplanarak yapılır; raporlayıcılar ek işlem yapmaz.
- **Deterministik çıktı.** Bulgular `(dosya, satır, kolon, kural, parmak izi)` sırasıyla sıralanır; SBOM serisi ve zaman damgası sabit kaynaklardan üretilir.

## 2. Modüller

Kaynak kökü: `kalkan/`.

| Modül | Sorumluluk |
|---|---|
| `cli.py` | Click tabanlı ana grup (`main`), `scan`, `rules list/validate/test`, `version`. Çıkış kodları: 0 temiz, 1 eşik aşıldı / test başarısız, 2 kullanım veya kural hatası. Sonunda `kalkan/commands/` altındaki modülleri yükler. |
| `commands/` | Ek alt komutlar: `baseline`, `init`, `sbom` (ve `deps`), `explain`. Her biri `from kalkan.cli import main` ile komut ekler. |
| `config.py` | `.kalkan.yaml` yükleme ve doğrulama (`severity`, `fail-on`, `exclude`, `disable-rules`, `rules-dir`, `format`), kural seçimi (`select_rules`). CLI bayrakları yapılandırmayı ezer. |
| `walker.py` | Dizin yürüyücü. `.gitignore` ve `.kalkanignore` (`IgnoreSet`), ikili dosya tespiti, `--max-file-size` sınırı, varsayılan dışlanan dizinler (`node_modules`, `.git`, `venv`, ...), yerleşik kural fixture'larını dışlama. |
| `engine/loader.py` | YAML kural yükleme, şema doğrulama, kategori ve kimlik çakışması kontrolü, `load_rules`. Hatalar `KuralHatasi` (dosya + alan + kural kimliği) olarak verilir. |
| `engine/rule.py` | `Rule`, `Matcher` veri sınıfları; kapsam (`applies_to`) mantığı; `MATCHER_TYPES`, `OPS`, `LANGUAGE_GLOBS` sabitleri. |
| `engine/matcher.py` | Matcher çalıştırıcıları (`regex`, `keyword`, `entropy`, `path`, `yaml-path`, `json-path`), `and`/`or` ve `negative` değerlendirmesi, `mask_value`, `shannon_entropy`. |
| `engine/context.py` | `FileContext` (dosya metni ve yardımcılar) ile `Hit` (ham eşleşme). Matcher ve check'ler yalnızca bunu görür. |
| `engine/scanner.py` | Dosya başına kural seçimi, `kalkan:ignore` ayrıştırması, `Hit` → `Finding` dönüşümü ve maskeleme, paralel tarama (`scan_path`). |
| `engine/ruletest.py` | `tests/<ID>/pos*|neg*` fixture'larıyla kural testi (`rules test`). |
| `models.py` | `Severity` (IntEnum), `Finding` (parmak izi), `ScanStats`, `ScanResult`. Tüm modüllerin ortak veri tipleri. |
| `plugins/` | Python check kayıt defteri (`register_check`) ve IaC/bağımlılık check'leri: `iac_docker`, `iac_compose`, `iac_k8s`, `iac_gha`, `iac_hcl`, `iac_terraform`, `iac_common`, `deps_hygiene`, `deps_vuln`, `config_gitignore`. |
| `deps/` | Manifest ve kilit dosyası ayrıştırıcıları (`parsers.py`: requirements, poetry, Pipfile.lock, package(-lock).json, yarn, pnpm, go.mod/go.sum, Cargo.lock, composer.lock, Gemfile.lock), sürüm karşılaştırma (`versions.py`: semver, PEP 440, Go, gem), yerel OSV advisory veritabanı (`db.py`), typosquatting (`typo.py`), CycloneDX üretimi (`sbom.py`). |
| `reporters/` | `terminal`, `json`, `sarif` (2.1.0), `markdown`, `html` raporlayıcıları. Kayıt defteri `register_reporter` ile. |
| `baseline.py` | Baseline yazma/okuma/uygulama. Yalnızca parmak izi, kural kimliği, dosya, satır ve zaman damgası saklanır. |
| `score.py` | Güvenlik skoru: `round(100 * exp(-toplam_agirlik / 50))`, ağırlıklar critical 25, high 10, medium 4, low 1, info 0. |

## 3. Veri akışı

Bir `kalkan scan PATH` çağrısının adımları:

1. **Yapılandırma.** `find_config` tarama kökündeki `.kalkan.yaml` dosyasını (veya `--config`) okur. CLI bayrakları değerleri ezer.
2. **Kural yükleme.** `load_rules` yerleşik dizini (`kalkan/rules`) ve `--rules-dir` dizinlerini okur. `--only-category` ile kategori süzülür. Ardından `select_rules` `--disable-rule` ve `--enable-only` ile daraltır.
3. **Eklenti yükleme.** Python check'ler `kalkan/plugins` paketinden yüklenir; yaml kurallardaki `check` adları bu kayıt defterinde aranır.
4. **Dolaşma.** `Walker` dizin girdilerini ada göre sıralı gezer; `.gitignore`, `.kalkanignore`, `--exclude`, ikili ve büyük dosyalar atlanır. Atlama sebepleri `stats.skipped_reasons` içinde sayılır.
5. **Tarama.** Her dosya için `FileContext` oluşturulur. Kapsamı (`applies_to`) tutan kurallar çalıştırılır: yaml kurallar matcher zincirinden, `kind: python` kurallar kayıtlı check'ten geçer. Check'in hatası tarama döngüsünü durdurmaz, `stats.errors` içine yazılır.
6. **Bulgu üretimi.** `_to_finding` ham `Hit` değerini alır, `mask` kuralına göre maskeler, parmak izini (`sha256(rule_id + relpath + normalize(ham değer))`) hesaplar ve `Finding` oluşturur. `kalkan:ignore` ile bastırılanlar `findings_suppressed` sayacına eklenir.
7. **Paralellik.** `--jobs` 1 ise seri çalışır. Daha büyükse dosyalar parçalara bölünüp süreç havuzunda (process pool) işlenir; `0` CPU sayısını kullanır. Havuz kurulamaz ya da bozulursa tarama seri moda geri döner.
8. **Baseline.** `--baseline` verilmişse bu dosyadaki parmak izleri bulgu listesinden çıkarılır (`baseline_suppressed`).
9. **Süzme.** `ScanResult.filtered(min_severity)` `--severity` eşiğinin altını kaldırır.
10. **Raporlama.** Seçilen raporlayıcı metin üretir; `--output` varsa dosyaya yazılır. HTML ve Markdown raporları skoru `score.py` üzerinden hesaplar.
11. **Çıkış kodu.** `--fail-on` eşiği veya üstünde bulgu varsa 1, değilse 0.

Bağımlılık akışı (`kalkan deps`, `kalkan sbom`) aynı yürüyücüyü kullanır, ancak yalnızca `deps` kategorisindeki kuralları çalıştırır (`deps`) ya da manifestleri paket listesine çevirir (`sbom`). Zafiyet eşleşmesi için `deps/db.py` yerleşik ve kullanıcı OSV dizinlerini (`--advisory-db`, `KALKAN_ADVISORY_DB`) birleştirir.

## 4. Veri modeli

```
Finding
  rule_id, title, severity, category, file, line, column, end_line
  snippet, match            # sır kuralında maskeli
  description, remediation, references, cwe, tags
  fingerprint               # sha256(rule_id + file + normalize(match))

ScanResult
  findings: list[Finding]
  stats: ScanStats          # files_scanned, files_skipped, skipped_reasons,
                            # rules_loaded, findings_suppressed, baseline_suppressed,
                            # duration, errors
  root: str
```

JSON raporu bu yapıyı `tool` bilgisiyle birlikte serileştirir (`tool`, `root`, `stats`, `summary`, `findings`).

## 5. Genişletme noktaları

| Ne eklenir | Nereye | Kayıt |
|---|---|---|
| Yeni kural (matcher ile) | `kalkan/rules/<kategori>/<ad>.yaml` | Otomatik (dizin taraması) |
| Yeni kural seti (kullanıcıya özel) | Herhangi bir dizin, `--rules-dir` ya da `.kalkan.yaml` içinde `rules-dir` | Otomatik |
| Yeni Python check | `kalkan/plugins/<ad>.py` içinde `@register_check("ad")` | `load_plugins()` ile otomatik; kural `kind: python`, `check: ad` |
| Yeni raporlayıcı | `kalkan/reporters/<ad>.py` içinde `@register_reporter("ad")` | `load_reporters()` ile otomatik; `--format ad` |
| Yeni alt komut | `kalkan/commands/<ad>.py` içinde `@main.command("ad")` | `_load_extensions()` ile otomatik |
| Yeni manifest ayrıştırıcı | `kalkan/deps/parsers.py` (dosya adı tablosu ve `parse_*` fonksiyonu) | Tablo üzerinden |
| Yeni advisory kaynağı | Dizin: OSV JSON dosyaları, `--advisory-db` ya da `KALKAN_ADVISORY_DB` | Çalışma zamanında |

Ortak dosyalar (`cli.py`, `engine/loader.py`, `engine/scanner.py`, `reporters/__init__.py`, `plugins/__init__.py`) yalnızca çekirdek değişikliklerinde düzenlenir; eklenti eklemek için gerekmez.

## 6. Bilinen sınırlar

- Terraform kuralları dosyalar arası kaynak ilişkisini çözmez; her dosya kendi içinde değerlendirilir.
- `yaml-path` ve `json-path` matcher'ları yerleşik kurallarda kullanılmaz; yalnızca kullanıcı kurallarında denenmiştir.
- Yerel advisory veritabanı yalnızca sağlanan OSV kayıtlarını kullanır; uzak güncelleme yoktur (kapsam dışı).
- Satır içi bastırma yalnızca aynı satırda ya da yalnız-yorum üst satırda geçerlidir.
