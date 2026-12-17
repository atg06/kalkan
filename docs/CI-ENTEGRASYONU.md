# CI entegrasyonu

KALKAN bir komut satırı aracıdır; her CI sisteminde üç adımla çalışır: kurulum, tarama, sonuç yorumu. Bu belge GitHub Actions, GitLab CI ve pre-commit için hazır örnekler verir.

## Temel kalıp

| Adım | Komut | Notu |
|---|---|---|
| Kurulum | `pip install .` | Depo kökünde, Python 3.11+ |
| Rapor üretimi | `kalkan scan . --format sarif --output kalkan.sarif` | Eşik verilmezse çıkış kodu 0 |
| Kapı (gate) | `kalkan scan . --fail-on high --quiet` | Eşik aşılırsa çıkış kodu 1, iş başarısız olur |

Rapor üretimi ile kapı ayrı adımlarda yapılır; böylece eşik aşılsa bile rapor yüklenebilir. Çıkış kodları: 0 temiz, 1 eşik aşıldı, 2 kullanım veya yapılandırma hatası.

## GitHub Actions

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
      security-events: write        # SARIF yüklemek için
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

Notlar:
- `if: always()` SARIF adımının eşik kontrolü başarısız olsa bile çalışmasını sağlar.
- Özel depolarda code scanning için GitHub Advanced Security etkin olmalıdır; aksi halde yükleme reddedilir ve yalnızca kapı adımı sonucu belirler.
- Yalnızca değişen dosyaları taramak için `pull_request` tetikleyicisinde tarama yine tüm depoyu kapsar; hızlandırmak için `--exclude` ya da `.kalkan.yaml` içinde `exclude` kullanın.

### Baseline ile kademeli sıkılaştırma

Mevcut bulguları kabul edip yalnızca yeni bulgularda başarısız olmak için depoda bir baseline tutulur:

```yaml
      - name: Yalnizca yeni bulgularda basarisiz ol
        run: kalkan scan . --baseline .kalkan-baseline.json --fail-on high --quiet
```

Baseline dosyasını bir kez `kalkan baseline . --output .kalkan-baseline.json` ile üretip depoya ekleyin. Baseline sır değeri içermez; yalnızca parmak izi, kural kimliği, dosya ve satır tutar.

### Bağımlılık ve SBOM adımları (isteğe bağlı)

```yaml
      - name: Bagimlilik taramasi
        run: kalkan deps . --fail-on high --output deps.txt
      - name: SBOM uret
        run: kalkan sbom . --output sbom.json
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: kalkan-raporlari
          path: |
            kalkan.sarif
            sbom.json
```

`kalkan deps` `--quiet` bayrağını desteklemez; çıktıyı `--output` ile dosyaya yazın. Kendi OSV advisory dizininiz varsa `--advisory-db DIR` ile ekleyin.

## GitLab CI

`.gitlab-ci.yml`:

```yaml
stages:
  - test

kalkan:
  stage: test
  image: python:3.12-slim
  script:
    - pip install .
    - kalkan scan . --format json --output gl-kalkan.json
    - kalkan scan . --fail-on high --quiet
  artifacts:
    when: always
    expire_in: 1 week
    paths:
      - gl-kalkan.json
```

GitLab SARIF'i doğrudan göstermez; JSON raporu artifact olarak saklanır. JSON biçiminde üst düzey `summary` ve `findings` alanları bulunur.

## pre-commit

Kendi depolarında commit öncesi kontrol için `.pre-commit-config.yaml` içinde yerel bir kanca:

```yaml
repos:
  - repo: local
    hooks:
      - id: kalkan
        name: kalkan guvenlik taramasi
        entry: kalkan scan . --fail-on high --quiet
        language: system
        pass_filenames: false
        always_run: true
```

Kanca tüm depoyu tarar; `kalkan scan` tek bir yol aldığı için dosya adlarını parametre olarak geçirmek yerine `pass_filenames: false` kullanılır. Büyük depolarda `--baseline .kalkan-baseline.json` eklenmesi hızı ve gürültüyü azaltır.

Kanca kurulumu:

```bash
pip install pre-commit
pre-commit install
pre-commit run kalkan --all-files
```

## Yapılandırma dosyası ile CI

CI ortamında aynı ayarların kullanılması için depo kökünde `.kalkan.yaml` tutulur (ayrıntı için ana [README](../README.md#kalkanyaml-örneği)). CLI bayrakları yapılandırma dosyasını ezer; bu nedenle CI satırı yalnızca eşiği içerebilir:

```bash
kalkan scan . --fail-on high --quiet
```

## Sorun giderme

| Belirti | Olası neden | Çözüm |
|---|---|---|
| Çıkış kodu 2 | Geçersiz bayrak, geçersiz `.kalkan.yaml` ya da kural hatası | Hata mesajını okuyun; `kalkan rules validate` ile kuralları kontrol edin |
| Beklenmeyen bulgu | Fixture ya da üçüncü taraf kodu taranıyor | `--exclude`, `.kalkanignore` veya `.kalkan.yaml` içinde `exclude` kullanın |
| Eski bulgular her seferinde başarısız | Baseline yok ya da eski | `kalkan baseline` ile yeniden üretin ve depoya ekleyin |
| SARIF yüklenmiyor | Eksik `security-events: write` izni | İş tanımındaki `permissions` bloğunu kontrol edin |
