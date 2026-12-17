# Değişiklik günlüğü

Bu dosya [Keep a Changelog](https://keepachangelog.com/tr/1.1.0/) biçimini izler ve sürümler [Semantic Versioning](https://semver.org/lang/tr/) ile numaralanır.

## [0.2.0] - 2026-12-17

### Eklendi

- **Otomatik düzeltme:** `kalkan fix PATH` (varsayılan: yalnızca diff gösterir), `--apply` ile yazar. Düzeltme sonrası yeniden tarama ile doğrulanır; yol kaçışı, symlink, dosya değişimi ve UTF-8 olmayan dosyalara karşı korumalıdır.
- **Uyum raporu:** `kalkan compliance` (OWASP Top 10, CWE Top 25, CIS Docker/Kubernetes, PCI-DSS; bilgi amaçlı eşleme, denetim değildir).
- **Tarama geçmişi:** `kalkan track`, `history`, `diff`, `serve` (yerel, salt-okunur panel ve trend grafiği; yalnızca loopback; sırlar kaydedilmez).
- **Docker imajı**, **GitHub Action** (`action.yml`) ve **pre-commit kancası** (`kalkan hook`).
- **`kalkan rules new ID`:** kural ve pos/neg test iskeleti.
- **`kalkan watch`:** değişiklikte yeniden tarama ve yeni/düzelen bulgu özeti.
- **`kalkan licenses`:** bağımlılık lisans denetimi (yerel dosyalardan; GPL/AGPL/SSPL varsayılan yasak).

### Güvenlik

- Yeni kodda subprocess, eval, güvensiz YAML, ağ kullanımı yoktur (testle denetlenir); SQL parametrelidir; panel çıktısı kaçışlıdır ve Host başlığı denetlenir.

## [0.1.0] - 2026-12-17

İlk sürüm.

### Eklendi

- **Kural motoru:** YAML kural şeması (`id`, `info`, `scope`, `matchers`, `matchers-condition`, `mask`, `kind`), `regex`, `keyword`, `entropy`, `path`, `yaml-path` ve `json-path` matcher'ları, `and`/`or` koşulları, `negative` matcher'lar ve `kind: python` check'leri.
- **Kural doğrulama ve test:** `kalkan rules validate`, `kalkan rules test` (`tests/<ID>/pos*|neg*` fixture'ları), `kalkan rules list`.
- **Yerleşik kurallar (140):** sır 53, IaC 50, yapılandırma 30, bağımlılık 5 ve demo 2 kuralı.
- **Sır taraması:** Shannon entropi ile genel parola ve anahtar tespiti; sır değerlerini maskeleyen çıktı.
- **IaC taraması:** Dockerfile, Kubernetes, docker-compose, GitHub Actions ve Terraform (basit HCL ayrıştırıcı).
- **Yapılandırma taraması:** nginx, Apache, sshd, Redis, MongoDB, Django, Flask, Spring Boot, PHP, CORS, `.env` ve `.gitignore`.
- **Bağımlılık taraması:** requirements, poetry, Pipfile.lock, package(-lock).json, yarn, pnpm, go.mod/go.sum, Cargo.lock, composer.lock ve Gemfile.lock ayrıştırıcıları; yerel OSV advisory veritabanı ile zafiyet eşleşmesi; typosquatting şüphesi (`kalkan deps`).
- **SBOM:** CycloneDX 1.5 JSON üretimi (`kalkan sbom`), isteğe bağlı zafiyet alanları.
- **Raporlar:** terminal, JSON, SARIF 2.1.0, Markdown ve HTML; HTML ve Markdown raporlarında güvenlik skoru (0-100) ve not (A-F).
- **Baseline ve bastırma:** `kalkan baseline` ile parmak izi tabanlı baseline; `--baseline` ile yalnızca yeni bulgular; satır içi `kalkan:ignore`.
- **CLI:** `scan`, `deps`, `sbom`, `baseline`, `rules`, `explain`, `init`, `version`. `--severity`, `--fail-on`, `--format`, `--output`, `--rules-dir`, `--only-category`, `--jobs`, `--exclude`, `--disable-rule`, `--enable-only`, `--quiet`, `--stats`. Çıkış kodları: 0, 1, 2.
- **Yapılandırma:** `.kalkan.yaml` (`severity`, `fail-on`, `exclude`, `disable-rules`, `rules-dir`, `format`) ve `.kalkanignore`.
- **Paralel tarama:** `--jobs` ile süreç havuzu; havuz kullanılamazsa seri geri dönüş.
- **Dokümantasyon:** README, kural yazma rehberi, mimari belgesi ve CI entegrasyon belgesi.

### Güvenlik

- Kalkan çevrimdışı çalışır; ağ isteği yapmaz. Yerleşik advisory kayıtları yalnızca sahte `KALKAN-TEST-*` örnekleridir.
- Sır kurallarının bulgu değerleri raporlarda maskelenir (ilk 4 karakter ve `***`); baseline dosyası sır değeri saklamaz.
