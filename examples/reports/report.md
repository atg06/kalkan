# KALKAN Guvenlik Raporu

**Skor:** 0/100 | **Not:** F | **Toplam bulgu:** 72

Tarama koku: `examples/vulnerable-app` | Taranan dosya: 21 | Kural: 140 | Surum: 0.1.0

## Ozet

| Siddet | Adet |
|---|---|
| Kritik | 10 |
| Yuksek | 29 |
| Orta | 19 |
| Dusuk | 13 |
| Bilgi | 1 |

## Kategoriler

| Kategori | Bulgu | Agirlik |
|---|---|---|
| config | 18 | 177 |
| demo | 3 | 2 |
| deps | 7 | 49 |
| iac | 34 | 283 |
| secrets | 10 | 118 |

## En riskli dosyalar

| Dosya | Bulgu | Agirlik |
|---|---|---|
| `.env` | 8 | 89 |
| `k8s/deployment.yaml` | 10 | 70 |
| `main.tf` | 7 | 70 |
| `docker-compose.yml` | 5 | 59 |
| `sshd_config` | 5 | 50 |
| `.github/workflows/ci.yml` | 4 | 49 |
| `requirements.txt` | 5 | 41 |
| `Dockerfile` | 8 | 35 |
| `config/deploy_key.pem` | 1 | 25 |
| `mongod.conf` | 1 | 25 |

## Bulgular

### Kritik (10)

#### `SEC-STRIPE-001` Stripe canlı gizli anahtar (sk_live_)

- Konum: `.env:4`
- Kategori: secrets
- CWE: CWE-798

Stripe gizli/kısıtlı API anahtarı bulundu; ödeme verilerine ve işlemlere erişim sağlar.

```
STRIPE_SECRET_KEY=sk_l***
```

**Duzeltme onerisi:** Anahtarı Stripe Dashboard > Developers > API keys bölümünden 'Roll key' ile hemen yenileyin ve son işlemleri inceleyin. Sırrı kaynak koddan çıkarıp ortam değişkeni ya da gizli yönetim servisinden okuyun, git geçmişindeki kopyayı temizleyin (git filter-repo) ve sızıntı dönemindeki erişim kayıtlarını inceleyin.

Referanslar:
- https://docs.stripe.com/keys
- https://cwe.mitre.org/data/definitions/798.html
- https://github.com/gitleaks/gitleaks

#### `IAC-GHA-001` GitHub Actions: pull_request_target ile PR kodu checkout ediliyor

- Konum: `.github/workflows/ci.yml:10`
- Kategori: iac
- CWE: CWE-94, CWE-829

pull_request_target tetikleyicisinde PR'in (guvenilmeyen) kodu checkout ediliyor.

```
ref: ${{ github.event.pull_request.head.sha }}
```

**Duzeltme onerisi:** pull_request_target içinde güvenilmeyen PR kodunu checkout etmeyin; pull_request kullanın veya ayrı, yetkisiz bir iş akışında derleyip sonucu artifact ile aktarın.

Referanslar:
- https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/
- https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions

#### `SEC-KEY-001` RSA/PKCS#8/DSA özel anahtarı

- Konum: `config/deploy_key.pem:1`
- Kategori: secrets
- CWE: CWE-798

Açık metin özel anahtar bloğu (RSA PRIVATE KEY) bulundu; sahibini taklit etmeye ve şifreli verileri çözmeye yarar.

```
----***
```

**Duzeltme onerisi:** Anahtar çiftini hemen yenileyin, eski ortak anahtarı tüm sistemlerden (authorized_keys, sertifika, CA) kaldırın. Sırrı kaynak koddan çıkarıp ortam değişkeni ya da gizli yönetim servisinden okuyun, git geçmişindeki kopyayı temizleyin (git filter-repo) ve sızıntı dönemindeki erişim kayıtlarını inceleyin.

Referanslar:
- https://cwe.mitre.org/data/definitions/321.html
- https://cwe.mitre.org/data/definitions/798.html
- https://github.com/gitleaks/gitleaks

#### `IAC-COMPOSE-001` docker-compose: privileged servis

- Konum: `docker-compose.yml:5`
- Kategori: iac
- CWE: CWE-250

Servis 'web': privileged: true (tam ana makine yetkisi).

```
privileged: true
```

**Duzeltme onerisi:** privileged kaldırın; gereken yetenek için cap_add ile en dar capability'yi ve devices ile yalnızca gereken aygıtı ekleyin.

Referanslar:
- https://www.cisecurity.org/benchmark/docker
- https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities

#### `IAC-K8S-001` Kubernetes: privileged kapsayıcı

- Konum: `k8s/deployment.yaml:22`
- Kategori: iac
- CWE: CWE-250

Kapsayici 'web': privileged: true (tam ana makine yetkisi).

```
privileged: true
```

**Duzeltme onerisi:** privileged değerini kaldırın veya false yapın; gereken özel yetenek için yalnızca ilgili capability'yi ekleyin.

Referanslar:
- https://kubernetes.io/docs/concepts/security/pod-security-standards/
- https://www.cisecurity.org/benchmark/kubernetes
- https://kubernetes.io/docs/tasks/configure-pod-container/security-context/

#### `IAC-TF-009` Terraform: IAM politikası her kaynakta her eyleme izin veriyor (*:*)

- Konum: `main.tf:19`
- Kategori: iac
- CWE: CWE-269, CWE-732

IAM politikasi her kaynakta her eyleme izin veriyor (Action "*" + Resource "*").

```
policy = jsonencode({
```

**Duzeltme onerisi:** En az ayrıcalık: yalnızca gereken eylemleri ve kaynak ARN'lerini listeleyin; IAM Access Analyzer ile politikayı doğrulayın.

Referanslar:
- https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#grant-least-privilege
- https://www.cisecurity.org/benchmark/amazon_web_services
- https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_policy

#### `CFG-MGO-001` MongoDB: bindIp 0.0.0.0 ve authorization etkin degil

- Konum: `mongod.conf:3`
- Kategori: config
- CWE: CWE-306, CWE-284

mongod tum arayuzlere baglaniyor ancak security.authorization: enabled tanimli degil; veritabani internetten kimlik dogrulamasiz erisilebilir olur.

```
bindIp: 0.0.0.0
```

**Duzeltme onerisi:** security.authorization: enabled yapin, yonetici kullanicisi olusturun ve bindIp'i yalniz gerekli adreslerle sinirlayin.

Referanslar:
- https://www.mongodb.com/docs/manual/administration/security-checklist/
- https://www.cisecurity.org/benchmark/mongodb

#### `CFG-RDS-002` Redis: dis arayuze acik ve parola (requirepass) yok

- Konum: `redis.conf:1`
- Kategori: config
- CWE: CWE-306, CWE-287

Redis tum arayuzlere baglanir (bind 0.0.0.0 / protected-mode no) fakat requirepass veya ACL dosyasi tanimli degil; kimlik dogrulamasiz erisim mumkundur.

```
bind 0.0.0.0
```

**Duzeltme onerisi:** Guclu bir requirepass (veya ACL kullanicilari) tanimlayin ve bind'i yalniz gerekli adreslerle sinirlayin.

Referanslar:
- https://redis.io/docs/latest/operate/oss_and_stack/management/security/
- https://www.cisecurity.org/benchmark/redis

#### `DEP-VULN-001` Bilinen zafiyetli bagimlilik

- Konum: `requirements.txt:3`
- Kategori: deps
- CWE: CWE-1395

kalkan-demo-crit 1.0.0 bilinen zafiyet iceriyor (KALKAN-TEST-0007, KALKAN-TEST-ALIAS-7): Sahte kayit: CVSS vektorlu kritik ornek. Duzeltilmis surum: 2.0.0.

```
kalkan-demo-crit 1.0.0 -> Duzeltilmis surum: 2.0.0
```

**Duzeltme onerisi:** Bulgu mesajindaki duzeltilmis surume yukseltin ve kilit dosyasini yeniden uretin.

Referanslar:
- https://ossf.github.io/osv-schema/

#### `CFG-SSH-003` sshd: bos parolalara izin veriliyor (PermitEmptyPasswords yes)

- Konum: `sshd_config:4`
- Kategori: config
- CWE: CWE-258

PermitEmptyPasswords yes, parolasi bos hesaplarin SSH ile dogrulanmasina izin verir.

```
PermitEmptyPasswords yes
```

**Duzeltme onerisi:** PermitEmptyPasswords ayarini 'no' yapin ve bos parolali tum hesaplara parola atayin veya hesabi kilitleyin.

Referanslar:
- https://www.cisecurity.org/benchmark/distribution_independent_linux
- https://man.openbsd.org/sshd_config

### Yuksek (29)

#### `SEC-AWS-001` AWS erişim anahtarı kimliği (AKIA/ASIA)

- Konum: `.env:2`
- Kategori: secrets
- CWE: CWE-798

AWS IAM erişim anahtarı kimliği kaynak kodda bulundu. Gizli anahtarla birlikte sızarsa hesap ele geçirilebilir.

```
AWS_ACCESS_KEY_ID=AKIA***
```

**Duzeltme onerisi:** IAM konsolundan ilgili erişim anahtarını devre dışı bırakıp silin ve yenisini oluşturun. Sırrı kaynak koddan çıkarıp ortam değişkeni ya da gizli yönetim servisinden okuyun, git geçmişindeki kopyayı temizleyin (git filter-repo) ve sızıntı dönemindeki erişim kayıtlarını inceleyin.

Referanslar:
- https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html
- https://cwe.mitre.org/data/definitions/798.html
- https://github.com/gitleaks/gitleaks

#### `SEC-GITHUB-001` GitHub kişisel erişim belirteci (ghp_)

- Konum: `.env:3`
- Kategori: secrets
- CWE: CWE-798

GitHub kimlik doğrulama belirteci bulundu; depo ve organizasyon verilerine yetkili erişim sağlayabilir.

```
GITHUB_TOKEN=ghp_***
```

**Duzeltme onerisi:** Belirteci GitHub > Settings > Developer settings bölümünden iptal edin (revoke) ve yenisini oluşturun. Sırrı kaynak koddan çıkarıp ortam değişkeni ya da gizli yönetim servisinden okuyun, git geçmişindeki kopyayı temizleyin (git filter-repo) ve sızıntı dönemindeki erişim kayıtlarını inceleyin.

Referanslar:
- https://docs.github.com/authentication/keeping-your-account-and-data-secure/token-expiration-and-revocation
- https://cwe.mitre.org/data/definitions/798.html
- https://github.com/gitleaks/gitleaks

#### `SEC-SLACK-001` Slack API belirteci (xoxb/xoxp/xoxa)

- Konum: `.env:5`
- Kategori: secrets
- CWE: CWE-798

Slack bot/kullanıcı belirteci bulundu; çalışma alanı mesajlarına ve kanallara erişim sağlayabilir.

```
SLACK_BOT_TOKEN=xoxb***
```

**Duzeltme onerisi:** Belirteci Slack uygulama yönetiminden (OAuth & Permissions) yeniden oluşturup eskisini iptal edin. Sırrı kaynak koddan çıkarıp ortam değişkeni ya da gizli yönetim servisinden okuyun, git geçmişindeki kopyayı temizleyin (git filter-repo) ve sızıntı dönemindeki erişim kayıtlarını inceleyin.

Referanslar:
- https://api.slack.com/authentication/token-types
- https://cwe.mitre.org/data/definitions/798.html
- https://github.com/gitleaks/gitleaks

#### `SEC-SENDGRID-001` SendGrid API anahtarı (SG.)

- Konum: `.env:6`
- Kategori: secrets
- CWE: CWE-798

SendGrid API anahtarı bulundu; hesap adına e-posta gönderimine izin verir (kimlik avı riski).

```
SENDGRID_API_KEY=SG.5***
```

**Duzeltme onerisi:** Anahtarı SendGrid > Settings > API Keys bölümünden silip yenisini oluşturun. Sırrı kaynak koddan çıkarıp ortam değişkeni ya da gizli yönetim servisinden okuyun, git geçmişindeki kopyayı temizleyin (git filter-repo) ve sızıntı dönemindeki erişim kayıtlarını inceleyin.

Referanslar:
- https://docs.sendgrid.com/ui/account-and-settings/api-keys
- https://cwe.mitre.org/data/definitions/798.html
- https://github.com/gitleaks/gitleaks

#### `SEC-OPENAI-001` OpenAI API anahtarı (sk-)

- Konum: `.env:7`
- Kategori: secrets
- CWE: CWE-798

OpenAI API anahtarı bulundu; faturalandırılan model çağrılarının kötüye kullanımına yol açar.

```
OPENAI_API_KEY=sk-p***
```

**Duzeltme onerisi:** Anahtarı platform.openai.com > API keys bölümünden silip yenisini oluşturun ve kullanım kayıtlarını inceleyin. Sırrı kaynak koddan çıkarıp ortam değişkeni ya da gizli yönetim servisinden okuyun, git geçmişindeki kopyayı temizleyin (git filter-repo) ve sızıntı dönemindeki erişim kayıtlarını inceleyin.

Referanslar:
- https://platform.openai.com/docs/api-reference/authentication
- https://cwe.mitre.org/data/definitions/798.html
- https://github.com/gitleaks/gitleaks

#### `SEC-DB-001` PostgreSQL bağlantı dizesinde parola

- Konum: `.env:8`
- Kategori: secrets
- CWE: CWE-798

PostgreSQL bağlantı dizesinde açık metin parola bulundu; veritabanı/servis erişimi sızabilir.

```
BASE_URL=postgresql://appuser:PyIE***...
```

**Duzeltme onerisi:** Parolayı hemen değiştirin ve bağlantı bilgisini ortam değişkeninden ya da gizli yönetim servisinden oluşturun. Sırrı kaynak koddan çıkarıp ortam değişkeni ya da gizli yönetim servisinden okuyun, git geçmişindeki kopyayı temizleyin (git filter-repo) ve sızıntı dönemindeki erişim kayıtlarını inceleyin.

Referanslar:
- https://www.postgresql.org/docs/current/libpq-connect.html#LIBPQ-CONNSTRING
- https://cwe.mitre.org/data/definitions/798.html
- https://github.com/gitleaks/gitleaks

#### `IAC-GHA-004` GitHub Actions: permissions: write-all

- Konum: `.github/workflows/ci.yml:3`
- Kategori: iac
- CWE: CWE-269

permissions: write-all GITHUB_TOKEN'a tum yazma yetkilerini verir.

```
permissions: write-all
```

**Duzeltme onerisi:** permissions altında yalnızca gereken kapsamları (örn. contents: read) verin; varsayılanı read-all/boş tutun.

Referanslar:
- https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions#using-permissions
- https://docs.github.com/en/actions/writing-workflows/choosing-what-your-workflow-does/controlling-permissions-for-github_token

#### `IAC-GHA-002` GitHub Actions: run içinde güvenilmeyen ${{ github.event.* }} ifadesi (script injection)

- Konum: `.github/workflows/ci.yml:13`
- Kategori: iac
- CWE: CWE-94, CWE-77

Guvenilmeyen github.event.* ifadesi dogrudan betige enjekte ediliyor (script injection); env uzerinden gecirin.

```
run: echo "PR basligi ${{ github.event.pull_request.title }}"
```

**Duzeltme onerisi:** İfadeyi env: ile bir ortam değişkenine atayıp betikte "$DEGISKEN" olarak kullanın veya actions/github-script içinde bağlamdan okuyun.

Referanslar:
- https://securitylab.github.com/resources/github-actions-untrusted-input/
- https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions

#### `IAC-DOCKER-006` Dockerfile: ENV/ARG içinde açık metin sır

- Konum: `Dockerfile:4`
- Kategori: iac
- CWE: CWE-798, CWE-256

ARG API_TOKEN icinde acik metin sir var (imaj katmanlarinda kalir).

```
de***...
```

**Duzeltme onerisi:** Sırları imaja gömmeyin; çalışma zamanında ortam değişkeni/secret yöneticisi, derleme zamanında BuildKit --mount=type=secret kullanın.

Referanslar:
- https://docs.docker.com/build/building/secrets/
- https://owasp.org/Top10/A02_2021-Cryptographic_Failures/
- https://github.com/hadolint/hadolint/wiki/DL3044

#### `IAC-DOCKER-004` Dockerfile: uzak betik indirilip doğrudan kabukta çalıştırılıyor (curl | sh)

- Konum: `Dockerfile:7`
- Kategori: iac
- CWE: CWE-494

Uzak betik indirilip dogrudan kabukta calistiriliyor (curl | sh).

```
RUN curl -fsSL https://downloads.invalid/install.sh | sh
```

**Duzeltme onerisi:** Betiği indirin, sağlama toplamını/imzasını doğrulayın, sonra çalıştırın; mümkünse paket yöneticisini kullanın.

Referanslar:
- https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/
- https://slsa.dev/spec/v1.0/threats

#### `CFG-FLK-001` Flask: app.run(debug=True)

- Konum: `app/web.py:6`
- Kategori: config
- CWE: CWE-489, CWE-94

Flask uygulamasi debug=True ile calistiriliyor; Werkzeug etkilesimli hata ayiklayicisi uzaktan kod calistirmaya yol acabilir.

```
app.run(debug=True)
```

**Duzeltme onerisi:** Uretimde debug=False kullanin ve uygulamayi gunicorn/uwsgi gibi bir WSGI sunucusu ile calistirin.

Referanslar:
- https://flask.palletsprojects.com/en/stable/debugging/
- https://owasp.org/www-project-application-security-verification-standard/

#### `CFG-SPR-001` Spring Boot: tum actuator uc noktalari acik (properties)

- Konum: `application.properties:1`
- Kategori: config
- CWE: CWE-200, CWE-284

management.endpoints.web.exposure.include=* tum actuator uc noktalarini (env, heapdump, beans...) web uzerinden acar.

```
management.endpoints.web.exposure.include=*
```

**Duzeltme onerisi:** Yalniz gerekli uc noktalari listeleyin (include=health,info) ve actuator'u Spring Security ile koruyun.

Referanslar:
- https://docs.spring.io/spring-boot/reference/actuator/endpoints.html
- https://owasp.org/www-project-application-security-verification-standard/

#### `IAC-COMPOSE-002` docker-compose: docker.sock bağlanmış

- Konum: `docker-compose.yml:10`
- Kategori: iac
- CWE: CWE-668

Servis 'web': docker.sock baglaniyor (konteynerden ana makineye tam kontrol).

```
- /var/run/docker.sock:/var/run/docker.sock
```

**Duzeltme onerisi:** docker.sock bağlamayın; gerekiyorsa salt-okunur bir socket proxy (örn. docker-socket-proxy) ile sınırlı API izni verin.

Referanslar:
- https://www.cisecurity.org/benchmark/docker
- https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html#rule-1-do-not-expose-the-docker-daemon-socket-even-to-the-containers

#### `IAC-COMPOSE-004` docker-compose: ortamda düz metin parola/sır

- Konum: `docker-compose.yml:13`
- Kategori: iac
- CWE: CWE-798, CWE-256

Servis 'web': DB_PASSWORD ortam degiskeninde acik metin parola/sir.

```
- hunt***...
```

**Duzeltme onerisi:** Değerleri .env (depoya eklenmeyen), Docker secrets veya harici bir secret yöneticisinden okuyun; ${VAR} referansı kullanın.

Referanslar:
- https://docs.docker.com/compose/how-tos/use-secrets/
- https://owasp.org/Top10/A02_2021-Cryptographic_Failures/

#### `IAC-COMPOSE-006` docker-compose: tehlikeli cap_add (SYS_ADMIN/ALL)

- Konum: `docker-compose.yml:14`
- Kategori: iac
- CWE: CWE-250

Servis 'web': tehlikeli capability: SYS_ADMIN.

```
cap_add:
```

**Duzeltme onerisi:** cap_drop: [ALL] ile başlayıp yalnızca gereken dar capability'leri ekleyin.

Referanslar:
- https://www.cisecurity.org/benchmark/docker
- https://man7.org/linux/man-pages/man7/capabilities.7.html

#### `IAC-K8S-004` Kubernetes: hostNetwork etkin

- Konum: `k8s/deployment.yaml:16`
- Kategori: iac
- CWE: CWE-668

hostNetwork: true - pod ana makinenin ag ad alanini paylasiyor.

```
hostNetwork: true
```

**Duzeltme onerisi:** Pod spec içinden hostNetwork alanını kaldırın veya false yapın.

Referanslar:
- https://kubernetes.io/docs/concepts/security/pod-security-standards/
- https://www.cisecurity.org/benchmark/kubernetes

#### `IAC-K8S-005` Kubernetes: hostPID etkin

- Konum: `k8s/deployment.yaml:17`
- Kategori: iac
- CWE: CWE-668

hostPID: true - pod ana makinenin surec ad alanini paylasiyor.

```
hostPID: true
```

**Duzeltme onerisi:** Pod spec içinden hostPID alanını kaldırın veya false yapın.

Referanslar:
- https://kubernetes.io/docs/concepts/security/pod-security-standards/
- https://www.cisecurity.org/benchmark/kubernetes

#### `IAC-K8S-007` Kubernetes: hostPath birimi bağlanmış

- Konum: `k8s/deployment.yaml:33`
- Kategori: iac
- CWE: CWE-668

hostPath birimi ana makine dizinini baglar: /

```
hostPath:
```

**Duzeltme onerisi:** hostPath yerine emptyDir, PersistentVolumeClaim veya ConfigMap/Secret birimleri kullanın.

Referanslar:
- https://kubernetes.io/docs/concepts/security/pod-security-standards/#baseline
- https://kubernetes.io/docs/concepts/storage/volumes/#hostpath

#### `IAC-TF-001` Terraform: S3 kovası herkese açık ACL

- Konum: `main.tf:4`
- Kategori: iac
- CWE: CWE-732, CWE-284

S3 ACL 'public-read' kovayi herkese/kimligi dogrulanmis kullanicilara acar.

```
acl    = "public-read"
```

**Duzeltme onerisi:** ACL'yi private yapın ve BucketOwnerEnforced ile ACL'leri devre dışı bırakın; erişimi IAM/bucket policy ile verin.

Referanslar:
- https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket_acl
- https://www.cisecurity.org/benchmark/amazon_web_services
- https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html

#### `IAC-TF-004` Terraform: güvenlik grubu SSH (22) portunu 0.0.0.0/0'a açıyor

- Konum: `main.tf:13`
- Kategori: iac
- CWE: CWE-284, CWE-668

SSH (port 22) tum internete (0.0.0.0/0) acik.

```
cidr_blocks = ["0.0.0.0/0"]
```

**Duzeltme onerisi:** cidr_blocks değerini yönetim ağı/VPN CIDR'ına daraltın veya SSM Session Manager gibi portsuz erişim kullanın.

Referanslar:
- https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/security_group
- https://www.cisecurity.org/benchmark/amazon_web_services
- https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html

#### `IAC-TF-006` Terraform: RDS örneği internetten erişilebilir

- Konum: `main.tf:31`
- Kategori: iac
- CWE: CWE-284

RDS veritabani internetten erisilebilir (publicly_accessible = true).

```
publicly_accessible = true
```

**Duzeltme onerisi:** publicly_accessible = false yapın; veritabanını özel alt ağlarda tutun, erişimi uygulama güvenlik grubuyla sınırlayın.

Referanslar:
- https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/db_instance
- https://www.cisecurity.org/benchmark/amazon_web_services

#### `IAC-TF-007` Terraform: RDS depolama şifrelemesi kapalı

- Konum: `main.tf:32`
- Kategori: iac
- CWE: CWE-311

RDS depolama sifrelemesi kapali (storage_encrypted != true).

```
storage_encrypted   = false
```

**Duzeltme onerisi:** storage_encrypted = true ve gerekiyorsa kms_key_id tanımlayın (mevcut örnekler için şifreli anlık görüntüden yeniden oluşturun).

Referanslar:
- https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/db_instance#storage_encrypted
- https://www.cisecurity.org/benchmark/amazon_web_services

#### `CFG-NGX-004` nginx: eski SSL/TLS protokolu etkin (SSLv3, TLSv1, TLSv1.1)

- Konum: `nginx.conf:10`
- Kategori: config
- CWE: CWE-326, CWE-327

ssl_protocols icinde SSLv2/SSLv3/TLSv1/TLSv1.1 var; bu surumler POODLE, BEAST gibi saldirilara aciktir ve PCI-DSS tarafindan yasaklidir.

```
ssl_protocols TLSv1 TLSv1.1;
```

**Duzeltme onerisi:** 'ssl_protocols TLSv1.2 TLSv1.3;' kullanin.

Referanslar:
- https://www.cisecurity.org/benchmark/nginx
- https://nginx.org/en/docs/

#### `DEP-VULN-001` Bilinen zafiyetli bagimlilik

- Konum: `requirements.txt:2`
- Kategori: deps
- CWE: CWE-1395

kalkan-demo-lib 1.3.0 bilinen zafiyet iceriyor (KALKAN-TEST-0001): Sahte kayit: kalkan-demo-lib 1.4.2 oncesi. Duzeltilmis surum: 1.4.2.

```
kalkan-demo-lib 1.3.0 -> Duzeltilmis surum: 1.4.2
```

**Duzeltme onerisi:** Bulgu mesajindaki duzeltilmis surume yukseltin ve kilit dosyasini yeniden uretin.

Referanslar:
- https://ossf.github.io/osv-schema/

#### `CFG-CORS-001` CORS: joker origin (*) ile credentials birlikte

- Konum: `server.js:5`
- Kategori: config
- CWE: CWE-942, CWE-346

Ayni dosyada Access-Control-Allow-Origin '*' ve credentials=true birlikte ayarlanmis; kimlik bilgili capraz kaynak istekleri her siteye acilir (veya yanlis yapilandirilmis yansitma ile hesap ele gecirilir).

```
app.use(cors({ origin: '*', credentials: true }));
```

**Duzeltme onerisi:** Origin icin acik bir izin listesi kullanin (ornek: https://app.ornek.com) ve joker origin ile credentials'i birlikte kullanmayin.

Referanslar:
- https://developer.mozilla.org/docs/Web/HTTP/CORS#credentialed_requests_and_wildcards
- https://cwe.mitre.org/data/definitions/942.html
- https://owasp.org/www-project-application-security-verification-standard/

#### `CFG-CORS-001` CORS: joker origin (*) ile credentials birlikte

- Konum: `server.js:5`
- Kategori: config
- CWE: CWE-942, CWE-346

Ayni dosyada Access-Control-Allow-Origin '*' ve credentials=true birlikte ayarlanmis; kimlik bilgili capraz kaynak istekleri her siteye acilir (veya yanlis yapilandirilmis yansitma ile hesap ele gecirilir).

```
app.use(cors({ origin: '*', credentials: true }));
```

**Duzeltme onerisi:** Origin icin acik bir izin listesi kullanin (ornek: https://app.ornek.com) ve joker origin ile credentials'i birlikte kullanmayin.

Referanslar:
- https://developer.mozilla.org/docs/Web/HTTP/CORS#credentialed_requests_and_wildcards
- https://cwe.mitre.org/data/definitions/942.html
- https://owasp.org/www-project-application-security-verification-standard/

#### `CFG-DJG-001` Django: DEBUG=True

- Konum: `settings.py:3`
- Kategori: config
- CWE: CWE-489, CWE-215

settings.py icinde DEBUG=True; hata sayfalari ayarlari, ortam degiskenlerini ve kaynak kodu sizdirir.

```
DEBUG = True
```

**Duzeltme onerisi:** Uretimde DEBUG=False yapin; degeri ortam degiskeninden okuyun: DEBUG = os.environ.get('DJANGO_DEBUG') == '1'.

Referanslar:
- https://docs.djangoproject.com/en/stable/howto/deployment/checklist/
- https://owasp.org/www-project-application-security-verification-standard/

#### `CFG-SSH-001` sshd: root girisine izin veriliyor (PermitRootLogin yes)

- Konum: `sshd_config:2`
- Kategori: config
- CWE: CWE-250

PermitRootLogin yes ayari root hesabina dogrudan SSH ile girisi acar; kaba kuvvet saldirilarinin hedefi buyur.

```
PermitRootLogin yes
```

**Duzeltme onerisi:** PermitRootLogin ayarini 'no' (veya 'prohibit-password') yapin, yonetim icin sudo yetkili normal kullanici kullanin ve sshd'yi yeniden baslatin.

Referanslar:
- https://www.cisecurity.org/benchmark/distribution_independent_linux
- https://man.openbsd.org/sshd_config

#### `CFG-SSH-004` sshd: eski SSH protokol surumu 1 etkin (Protocol 1)

- Konum: `sshd_config:6`
- Kategori: config
- CWE: CWE-327

SSH protokol 1 kriptografik olarak kirik ve ortadaki adam saldirilarina acik; modern surumlerde kaldirilmistir.

```
Protocol 1
```

**Duzeltme onerisi:** 'Protocol 2' kullanin (veya satiri kaldirin; yeni OpenSSH yalniz protokol 2 destekler).

Referanslar:
- https://www.cisecurity.org/benchmark/distribution_independent_linux
- https://man.openbsd.org/sshd_config

### Orta (19)

#### `CFG-ENV-001` .env dosyasi repo kokunde

- Konum: `.env:1`
- Kategori: config
- CWE: CWE-540, CWE-312

Depo kokunde .env (veya .env.production vb.) dosyasi bulunuyor; gizli bilgiler sürüm kontrolune veya imaja sizabilir.

```
# SAHTE demo sirlari (gercek degil)
```

**Duzeltme onerisi:** Dosyayi .gitignore'a ekleyin, depodan kaldirin (git rm --cached) ve sizmis olabilecek sirlari yenileyin; ornek degerler icin .env.example kullanin.

Referanslar:
- https://12factor.net/config
- https://cwe.mitre.org/data/definitions/540.html

#### `IAC-GHA-003` GitHub Actions: üçüncü taraf action commit SHA ile sabitlenmemiş

- Konum: `.github/workflows/ci.yml:11`
- Kategori: iac
- CWE: CWE-829, CWE-1357

Ucuncu taraf action 'some-org/deploy-action@main' commit SHA ile sabitlenmemis.

```
- uses: some-org/deploy-action@main
```

**Duzeltme onerisi:** Üçüncü taraf action'ları tam 40 karakterlik commit SHA'sına sabitleyin (yanına sürümü yorum olarak yazın); Dependabot ile güncel tutun.

Referanslar:
- https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions#using-third-party-actions
- https://slsa.dev/spec/v1.0/threats

#### `IAC-DOCKER-001` Dockerfile: konteyner root kullanıcısıyla çalışıyor

- Konum: `Dockerfile:2`
- Kategori: iac
- CWE: CWE-250

USER talimati yok: konteyner varsayilan olarak root calisir.

```
FROM python:latest
```

**Duzeltme onerisi:** Uygulama için yetkisiz bir kullanıcı oluşturun (RUN useradd -r app) ve son aşamada USER app (veya sayısal UID) tanımlayın.

Referanslar:
- https://www.cisecurity.org/benchmark/docker
- https://docs.docker.com/develop/develop-images/instructions/#user
- https://github.com/hadolint/hadolint/wiki/DL3002

#### `IAC-DOCKER-002` Dockerfile: temel imaj :latest veya etiketsiz

- Konum: `Dockerfile:2`
- Kategori: iac
- CWE: CWE-1104

'python:latest' imaji :latest etiketi ile kullaniliyor.

```
FROM python:latest
```

**Duzeltme onerisi:** Temel imajı belirli bir sürüm etiketine, tercihen sha256 özetine sabitleyin (örn. python:3.12.4-slim@sha256:...).

Referanslar:
- https://github.com/hadolint/hadolint/wiki/DL3006
- https://github.com/hadolint/hadolint/wiki/DL3007
- https://docs.docker.com/develop/dev-best-practices/

#### `IAC-DOCKER-010` Dockerfile: SSH portu (22) EXPOSE edilmiş

- Konum: `Dockerfile:11`
- Kategori: iac
- CWE: CWE-284

SSH portu (22) disariya aciliyor.

```
EXPOSE 22 8000
```

**Duzeltme onerisi:** SSH yerine docker exec / kubectl exec kullanın; EXPOSE 22 talimatını ve sshd kurulumunu kaldırın.

Referanslar:
- https://www.cisecurity.org/benchmark/docker
- https://docs.docker.com/engine/security/

#### `SEC-GEN-001` Sabit kodlanmış parola ataması (yüksek entropi)

- Konum: `config/secrets.py:2`
- Kategori: secrets
- CWE: CWE-798

Kaynak kodda/yapılandırmada parola değişkenine sabit, yüksek entropili bir değer atanmış.

```
DB_PASSWORD = "Zq8!***...
```

**Duzeltme onerisi:** Değeri parolayı değiştirerek geçersiz kılın. Sırrı kaynak koddan çıkarıp ortam değişkeni ya da gizli yönetim servisinden okuyun, git geçmişindeki kopyayı temizleyin (git filter-repo) ve sızıntı dönemindeki erişim kayıtlarını inceleyin.

Referanslar:
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password
- https://cwe.mitre.org/data/definitions/798.html
- https://github.com/gitleaks/gitleaks

#### `SEC-GEN-001` Sabit kodlanmış parola ataması (yüksek entropi)

- Konum: `config/secrets.py:3`
- Kategori: secrets
- CWE: CWE-798

Kaynak kodda/yapılandırmada parola değişkenine sabit, yüksek entropili bir değer atanmış.

```
ADMIN_PASSWORD = "g24X***...
```

**Duzeltme onerisi:** Değeri parolayı değiştirerek geçersiz kılın. Sırrı kaynak koddan çıkarıp ortam değişkeni ya da gizli yönetim servisinden okuyun, git geçmişindeki kopyayı temizleyin (git filter-repo) ve sızıntı dönemindeki erişim kayıtlarını inceleyin.

Referanslar:
- https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password
- https://cwe.mitre.org/data/definitions/798.html
- https://github.com/gitleaks/gitleaks

#### `IAC-COMPOSE-003` docker-compose: network_mode host

- Konum: `docker-compose.yml:6`
- Kategori: iac
- CWE: CWE-668

Servis 'web': network_mode: host (ana makine agi paylasilir).

```
network_mode: host
```

**Duzeltme onerisi:** network_mode: host yerine özel bir bridge ağı ve gereken portlar için ports eşlemesi kullanın.

Referanslar:
- https://www.cisecurity.org/benchmark/docker
- https://docs.docker.com/engine/network/drivers/host/

#### `IAC-K8S-011` Kubernetes: imaj :latest veya etiketsiz

- Konum: `k8s/deployment.yaml:20`
- Kategori: iac
- CWE: CWE-1104

Kapsayici 'web': 'demo/web:latest' imaji :latest etiketli.

```
image: demo/web:latest
```

**Duzeltme onerisi:** İmajı sabit sürüm etiketine, tercihen sha256 özetine sabitleyin.

Referanslar:
- https://kubernetes.io/docs/concepts/containers/images/#image-names
- https://www.cisecurity.org/benchmark/kubernetes

#### `IAC-K8S-003` Kubernetes: runAsNonRoot ayarlanmamış

- Konum: `k8s/deployment.yaml:22`
- Kategori: iac
- CWE: CWE-250

Kapsayici 'web': runAsNonRoot: true ayarlanmamis (root calisabilir).

```
privileged: true
```

**Duzeltme onerisi:** Pod veya kapsayıcı securityContext içinde runAsNonRoot: true ve sıfır olmayan bir runAsUser tanımlayın.

Referanslar:
- https://kubernetes.io/docs/concepts/security/pod-security-standards/
- https://www.cisecurity.org/benchmark/kubernetes

#### `IAC-K8S-002` Kubernetes: allowPrivilegeEscalation kapatılmamış

- Konum: `k8s/deployment.yaml:23`
- Kategori: iac
- CWE: CWE-269

Kapsayici 'web': allowPrivilegeEscalation false olarak ayarlanmamis.

```
allowPrivilegeEscalation: true
```

**Duzeltme onerisi:** Kapsayıcı securityContext içinde allowPrivilegeEscalation: false ayarlayın.

Referanslar:
- https://kubernetes.io/docs/concepts/security/pod-security-standards/
- https://www.cisecurity.org/benchmark/kubernetes

#### `IAC-TF-003` Terraform: S3 kovasında sunucu tarafı şifreleme yok

- Konum: `main.tf:2`
- Kategori: iac
- CWE: CWE-311

S3 kovasi icin sunucu tarafi sifreleme yapilandirilmamis.

```
resource "aws_s3_bucket" "data" {
```

**Duzeltme onerisi:** aws_s3_bucket_server_side_encryption_configuration ile SSE-KMS (tercihen) veya SSE-S3 varsayılan şifrelemesi tanımlayın.

Referanslar:
- https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket_server_side_encryption_configuration
- https://www.cisecurity.org/benchmark/amazon_web_services

#### `CFG-NGX-003` nginx: dizin listeleme acik (autoindex on)

- Konum: `nginx.conf:5`
- Kategori: config
- CWE: CWE-548

autoindex on, dizin icerigini listeler ve yedek, yapilandirma gibi dosyalarin kesfedilmesine yol acar.

```
autoindex on;
```

**Duzeltme onerisi:** autoindex ayarini 'off' yapin (varsayilan) ve yalniz bilincli genel dizinlerde etkinlestirin.

Referanslar:
- https://www.cisecurity.org/benchmark/nginx
- https://nginx.org/en/docs/

#### `DEP-VULN-001` Bilinen zafiyetli bagimlilik

- Konum: `package-lock.json:6`
- Kategori: deps
- CWE: CWE-1395

kalkan-demo-npm 2.1.0 bilinen zafiyet iceriyor (KALKAN-TEST-0002): Sahte kayit: kalkan-demo-npm 2.x/3.0.x. Duzeltilmis surum: 2.3.1.

```
kalkan-demo-npm 2.1.0 -> Duzeltilmis surum: 2.3.1
```

**Duzeltme onerisi:** Bulgu mesajindaki duzeltilmis surume yukseltin ve kilit dosyasini yeniden uretin.

Referanslar:
- https://ossf.github.io/osv-schema/

#### `DEP-TYPO-001` Typosquatting suphesi (populer pakete benzer ad)

- Konum: `package.json:6`
- Kategori: deps
- CWE: CWE-1357

'expres' populer 'express' paketine cok benziyor (typosquatting suphesi); paket adini dogrulayin.

```
"expres": "*"
```

**Duzeltme onerisi:** Paket adini ve yayinciyi dogrulayin; amaclanan populer paketi kullanin.

Referanslar:
- https://owasp.org/www-project-top-10-ci-cd-security-risks/CICD-SEC-03-Dependency-Chain-Abuse

#### `CFG-PHP-001` php.ini: display_errors acik

- Konum: `php.ini:1`
- Kategori: config
- CWE: CWE-209

display_errors On; hata mesajlari (dosya yollari, SQL, yigin izi) kullaniciya gosterilir.

```
display_errors = On
```

**Duzeltme onerisi:** Uretimde display_errors=Off, log_errors=On ayarlayin ve hatalari error_log dosyasina yazdirin.

Referanslar:
- https://www.php.net/manual/en/ini.core.php
- https://owasp.org/www-project-top-ten/

#### `DEP-TYPO-001` Typosquatting suphesi (populer pakete benzer ad)

- Konum: `requirements.txt:5`
- Kategori: deps
- CWE: CWE-1357

'reqests' populer 'requests' paketine cok benziyor (typosquatting suphesi); paket adini dogrulayin.

```
reqests==2.31.0
```

**Duzeltme onerisi:** Paket adini ve yayinciyi dogrulayin; amaclanan populer paketi kullanin.

Referanslar:
- https://owasp.org/www-project-top-10-ci-cd-security-risks/CICD-SEC-03-Dependency-Chain-Abuse

#### `CFG-DJG-002` Django: ALLOWED_HOSTS joker (*)

- Konum: `settings.py:4`
- Kategori: config
- CWE: CWE-183, CWE-644

ALLOWED_HOSTS icinde '*' var; Host basligi dogrulamasi devre disi kalir ve host header injection / cache poisoning mumkun olur.

```
ALLOWED_HOSTS = ["*"]
```

**Duzeltme onerisi:** ALLOWED_HOSTS'a yalniz kendi alan adlarinizi yazin, ornek: ['ornek.com', 'www.ornek.com'].

Referanslar:
- https://docs.djangoproject.com/en/stable/howto/deployment/checklist/
- https://docs.djangoproject.com/en/stable/ref/settings/#allowed-hosts

#### `CFG-SSH-002` sshd: parola ile kimlik dogrulama acik (PasswordAuthentication yes)

- Konum: `sshd_config:3`
- Kategori: config
- CWE: CWE-307, CWE-521

Parola dogrulamasi kaba kuvvet ve parola doldurma saldirilarina aciktir; anahtar tabanli giris tercih edilmelidir.

```
PasswordAuthentication yes
```

**Duzeltme onerisi:** SSH anahtar cifti dagitin ve PasswordAuthentication ayarini 'no' yapin.

Referanslar:
- https://www.cisecurity.org/benchmark/distribution_independent_linux
- https://man.openbsd.org/sshd_config

### Dusuk (13)

#### `IAC-DOCKER-007` Dockerfile: HEALTHCHECK tanımlı değil

- Konum: `Dockerfile:2`
- Kategori: iac
- CWE: CWE-693

HEALTHCHECK talimati tanimli degil.

```
FROM python:latest
```

**Duzeltme onerisi:** HEALTHCHECK CMD ile uygulamanın canlılık denetimini tanımlayın (örn. HEALTHCHECK CMD curl -f http://localhost/health || exit 1).

Referanslar:
- https://www.cisecurity.org/benchmark/docker
- https://docs.docker.com/reference/dockerfile/#healthcheck

#### `IAC-DOCKER-003` Dockerfile: COPY yerine ADD kullanılıyor

- Konum: `Dockerfile:5`
- Kategori: iac
- CWE: CWE-829

ADD yerine COPY kullanin (ADD uzak URL indirir / otomatik acar).

```
ADD https://downloads.invalid/tool.sh /tmp/tool.sh
```

**Duzeltme onerisi:** Yerel dosyalar için COPY kullanın; uzak içerik gerekiyorsa curl/wget ile indirip sağlama toplamını doğrulayın.

Referanslar:
- https://github.com/hadolint/hadolint/wiki/DL3020
- https://docs.docker.com/develop/develop-images/instructions/#add-or-copy

#### `IAC-DOCKER-005` Dockerfile: apt-get install --no-install-recommends olmadan

- Konum: `Dockerfile:6`
- Kategori: iac
- CWE: CWE-1357

apt-get install --no-install-recommends olmadan calisiyor.

```
RUN apt-get update && apt-get install -y curl wget openssh-server
```

**Duzeltme onerisi:** apt-get install komutuna --no-install-recommends ekleyin ve ardından /var/lib/apt/lists dizinini temizleyin.

Referanslar:
- https://github.com/hadolint/hadolint/wiki/DL3015
- https://docs.docker.com/develop/develop-images/instructions/#apt-get

#### `DEMO-DEBUG-001` Hata ayiklama modu acik

- Konum: `app/web.py:6`
- Kategori: demo
- CWE: CWE-489

DEBUG = True ayari uretimde bilgi sizdirabilir.

```
app.run(debug=True)
```

**Duzeltme onerisi:** Uretimde DEBUG degerini False yapin ya da ortam degiskeninden okuyun.

Referanslar:
- https://cwe.mitre.org/data/definitions/489.html

#### `IAC-K8S-012` Kubernetes: default ad alanı kullanımı

- Konum: `k8s/deployment.yaml:5`
- Kategori: iac
- CWE: CWE-1188

Deployment 'default' ad alaninda.

```
namespace: default
```

**Duzeltme onerisi:** İş yükleri için özel ad alanları oluşturun ve metadata.namespace ile açıkça belirtin.

Referanslar:
- https://www.cisecurity.org/benchmark/kubernetes
- https://kubernetes.io/docs/concepts/overview/working-with-objects/namespaces/

#### `IAC-K8S-010` Kubernetes: kaynak limitleri (cpu/memory) eksik

- Konum: `k8s/deployment.yaml:19`
- Kategori: iac
- CWE: CWE-770

Kapsayici 'web': kaynak limiti eksik: cpu, memory.

```
- name: web
```

**Duzeltme onerisi:** resources.limits altında cpu ve memory değerlerini tanımlayın (ve uygun requests ekleyin).

Referanslar:
- https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/
- https://www.cisecurity.org/benchmark/kubernetes

#### `IAC-K8S-009` Kubernetes: readOnlyRootFilesystem etkin değil

- Konum: `k8s/deployment.yaml:22`
- Kategori: iac
- CWE: CWE-732

Kapsayici 'web': readOnlyRootFilesystem: true degil.

```
privileged: true
```

**Duzeltme onerisi:** securityContext.readOnlyRootFilesystem: true ayarlayın; yazma gerekiyorsa emptyDir bağlayın.

Referanslar:
- https://kubernetes.io/docs/concepts/security/pod-security-standards/
- https://kubernetes.io/docs/tasks/configure-pod-container/security-context/

#### `IAC-TF-011` Terraform: S3 erişim günlüğü (logging) kapalı

- Konum: `main.tf:2`
- Kategori: iac
- CWE: CWE-778

S3 erisim gunlugu (logging) yapilandirilmamis.

```
resource "aws_s3_bucket" "data" {
```

**Duzeltme onerisi:** logging bloğu veya aws_s3_bucket_logging kaynağı ile erişim günlüklerini ayrı bir kovaya yazdırın.

Referanslar:
- https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket_logging
- https://www.cisecurity.org/benchmark/amazon_web_services

#### `CFG-NGX-001` nginx: surum bilgisi aciga cikiyor (server_tokens on)

- Konum: `nginx.conf:4`
- Kategori: config
- CWE: CWE-200

server_tokens on, yanit basliklarinda ve hata sayfalarinda nginx surumunu gosterir; hedefli saldirilari kolaylastirir.

```
server_tokens on;
```

**Duzeltme onerisi:** http veya server blogunda 'server_tokens off;' ayarlayin.

Referanslar:
- https://www.cisecurity.org/benchmark/nginx
- https://nginx.org/en/docs/

#### `DEP-PIN-001` Surumu sabitlenmemis Python bagimliligi

- Konum: `requirements.txt:4`
- Kategori: deps
- CWE: CWE-1357

flask surumu sabitlenmemis ('flask>=2.0'); tekrarlanabilir olmayan kurulum.

```
flask>=2.0
```

**Duzeltme onerisi:** Bagimliligi tam surume sabitleyin (paket==1.2.3) ya da hash'li kilit dosyasi (pip-compile) kullanin.

Referanslar:
- https://pip.pypa.io/en/stable/topics/repeatable-installs/

#### `DEP-GIT-001` Git/URL kaynakli bagimlilik

- Konum: `requirements.txt:6`
- Kategori: deps
- CWE: CWE-829

mylib git kaynagindan geliyor; icerik registry denetimi ve imza kontrolu disinda.

```
mylib @ git+https://example.invalid/org/mylib.git@abc123
```

**Duzeltme onerisi:** Registry'deki imzali/dogrulanmis surumu kullanin; zorunluysa tam commit hash'ine sabitleyin.

Referanslar:
- https://owasp.org/www-project-top-10-ci-cd-security-risks/CICD-SEC-03-Dependency-Chain-Abuse

#### `DEMO-DEBUG-001` Hata ayiklama modu acik

- Konum: `settings.py:3`
- Kategori: demo
- CWE: CWE-489

DEBUG = True ayari uretimde bilgi sizdirabilir.

```
DEBUG = True
```

**Duzeltme onerisi:** Uretimde DEBUG degerini False yapin ya da ortam degiskeninden okuyun.

Referanslar:
- https://cwe.mitre.org/data/definitions/489.html

#### `CFG-SSH-005` sshd: X11 yonlendirme acik (X11Forwarding yes)

- Konum: `sshd_config:5`
- Kategori: config
- CWE: CWE-668

X11Forwarding yes, istemci ekranina/klavyesine erisim gibi ek saldiri yuzeyi acar; sunucularda nadiren gereklidir.

```
X11Forwarding yes
```

**Duzeltme onerisi:** X11Forwarding ayarini 'no' yapin; gerekliyse yalniz belirli kullanicilar icin Match blogunda acin.

Referanslar:
- https://www.cisecurity.org/benchmark/distribution_independent_linux
- https://man.openbsd.org/sshd_config

### Bilgi (1)

#### `DEMO-TODO-001` Birakilmis TODO/FIXME notu

- Konum: `main.py:8`
- Kategori: demo
- CWE: CWE-546

Kodda TODO veya FIXME notu birakilmis.

```
# TODO: kimlik dogrulamayi ekle
```

**Duzeltme onerisi:** Notu gidermek icin is kaydi acin veya duzeltin.

Referanslar:
- https://cwe.mitre.org/data/definitions/546.html

## Duzeltme onerileri (ozet)

- `CFG-MGO-001`: security.authorization: enabled yapin, yonetici kullanicisi olusturun ve bindIp'i yalniz gerekli adreslerle sinirlayin.
- `CFG-RDS-002`: Guclu bir requirepass (veya ACL kullanicilari) tanimlayin ve bind'i yalniz gerekli adreslerle sinirlayin.
- `CFG-SSH-003`: PermitEmptyPasswords ayarini 'no' yapin ve bos parolali tum hesaplara parola atayin veya hesabi kilitleyin.
- `DEP-VULN-001`: Bulgu mesajindaki duzeltilmis surume yukseltin ve kilit dosyasini yeniden uretin.
- `IAC-COMPOSE-001`: privileged kaldırın; gereken yetenek için cap_add ile en dar capability'yi ve devices ile yalnızca gereken aygıtı ekleyin.
- `IAC-GHA-001`: pull_request_target içinde güvenilmeyen PR kodunu checkout etmeyin; pull_request kullanın veya ayrı, yetkisiz bir iş akışında derleyip sonucu artifact ile aktarın.
- `IAC-K8S-001`: privileged değerini kaldırın veya false yapın; gereken özel yetenek için yalnızca ilgili capability'yi ekleyin.
- `IAC-TF-009`: En az ayrıcalık: yalnızca gereken eylemleri ve kaynak ARN'lerini listeleyin; IAM Access Analyzer ile politikayı doğrulayın.
- `SEC-KEY-001`: Anahtar çiftini hemen yenileyin, eski ortak anahtarı tüm sistemlerden (authorized_keys, sertifika, CA) kaldırın. Sırrı kaynak koddan çıkarıp ortam değişkeni ya da gizli yönetim servisinden okuyun, git geçmişindeki kopyayı temizleyin (git filter-repo) ve sızıntı dönemindeki erişim kayıtlarını inceleyin.
- `SEC-STRIPE-001`: Anahtarı Stripe Dashboard > Developers > API keys bölümünden 'Roll key' ile hemen yenileyin ve son işlemleri inceleyin. Sırrı kaynak koddan çıkarıp ortam değişkeni ya da gizli yönetim servisinden okuyun, git geçmişindeki kopyayı temizleyin (git filter-repo) ve sızıntı dönemindeki erişim kayıtlarını inceleyin.
- `CFG-CORS-001`: Origin icin acik bir izin listesi kullanin (ornek: https://app.ornek.com) ve joker origin ile credentials'i birlikte kullanmayin.
- `CFG-DJG-001`: Uretimde DEBUG=False yapin; degeri ortam degiskeninden okuyun: DEBUG = os.environ.get('DJANGO_DEBUG') == '1'.
- `CFG-FLK-001`: Uretimde debug=False kullanin ve uygulamayi gunicorn/uwsgi gibi bir WSGI sunucusu ile calistirin.
- `CFG-NGX-004`: 'ssl_protocols TLSv1.2 TLSv1.3;' kullanin.
- `CFG-SPR-001`: Yalniz gerekli uc noktalari listeleyin (include=health,info) ve actuator'u Spring Security ile koruyun.
- `CFG-SSH-001`: PermitRootLogin ayarini 'no' (veya 'prohibit-password') yapin, yonetim icin sudo yetkili normal kullanici kullanin ve sshd'yi yeniden baslatin.
- `CFG-SSH-004`: 'Protocol 2' kullanin (veya satiri kaldirin; yeni OpenSSH yalniz protokol 2 destekler).
- `IAC-COMPOSE-002`: docker.sock bağlamayın; gerekiyorsa salt-okunur bir socket proxy (örn. docker-socket-proxy) ile sınırlı API izni verin.
- `IAC-COMPOSE-004`: Değerleri .env (depoya eklenmeyen), Docker secrets veya harici bir secret yöneticisinden okuyun; ${VAR} referansı kullanın.
- `IAC-COMPOSE-006`: cap_drop: [ALL] ile başlayıp yalnızca gereken dar capability'leri ekleyin.
- `IAC-DOCKER-004`: Betiği indirin, sağlama toplamını/imzasını doğrulayın, sonra çalıştırın; mümkünse paket yöneticisini kullanın.
- `IAC-DOCKER-006`: Sırları imaja gömmeyin; çalışma zamanında ortam değişkeni/secret yöneticisi, derleme zamanında BuildKit --mount=type=secret kullanın.
- `IAC-GHA-002`: İfadeyi env: ile bir ortam değişkenine atayıp betikte "$DEGISKEN" olarak kullanın veya actions/github-script içinde bağlamdan okuyun.
- `IAC-GHA-004`: permissions altında yalnızca gereken kapsamları (örn. contents: read) verin; varsayılanı read-all/boş tutun.
- `IAC-K8S-004`: Pod spec içinden hostNetwork alanını kaldırın veya false yapın.
- `IAC-K8S-005`: Pod spec içinden hostPID alanını kaldırın veya false yapın.
- `IAC-K8S-007`: hostPath yerine emptyDir, PersistentVolumeClaim veya ConfigMap/Secret birimleri kullanın.
- `IAC-TF-001`: ACL'yi private yapın ve BucketOwnerEnforced ile ACL'leri devre dışı bırakın; erişimi IAM/bucket policy ile verin.
- `IAC-TF-004`: cidr_blocks değerini yönetim ağı/VPN CIDR'ına daraltın veya SSM Session Manager gibi portsuz erişim kullanın.
- `IAC-TF-006`: publicly_accessible = false yapın; veritabanını özel alt ağlarda tutun, erişimi uygulama güvenlik grubuyla sınırlayın.
- `IAC-TF-007`: storage_encrypted = true ve gerekiyorsa kms_key_id tanımlayın (mevcut örnekler için şifreli anlık görüntüden yeniden oluşturun).
- `SEC-AWS-001`: IAM konsolundan ilgili erişim anahtarını devre dışı bırakıp silin ve yenisini oluşturun. Sırrı kaynak koddan çıkarıp ortam değişkeni ya da gizli yönetim servisinden okuyun, git geçmişindeki kopyayı temizleyin (git filter-repo) ve sızıntı dönemindeki erişim kayıtlarını inceleyin.
- `SEC-DB-001`: Parolayı hemen değiştirin ve bağlantı bilgisini ortam değişkeninden ya da gizli yönetim servisinden oluşturun. Sırrı kaynak koddan çıkarıp ortam değişkeni ya da gizli yönetim servisinden okuyun, git geçmişindeki kopyayı temizleyin (git filter-repo) ve sızıntı dönemindeki erişim kayıtlarını inceleyin.
- `SEC-GITHUB-001`: Belirteci GitHub > Settings > Developer settings bölümünden iptal edin (revoke) ve yenisini oluşturun. Sırrı kaynak koddan çıkarıp ortam değişkeni ya da gizli yönetim servisinden okuyun, git geçmişindeki kopyayı temizleyin (git filter-repo) ve sızıntı dönemindeki erişim kayıtlarını inceleyin.
- `SEC-OPENAI-001`: Anahtarı platform.openai.com > API keys bölümünden silip yenisini oluşturun ve kullanım kayıtlarını inceleyin. Sırrı kaynak koddan çıkarıp ortam değişkeni ya da gizli yönetim servisinden okuyun, git geçmişindeki kopyayı temizleyin (git filter-repo) ve sızıntı dönemindeki erişim kayıtlarını inceleyin.
- `SEC-SENDGRID-001`: Anahtarı SendGrid > Settings > API Keys bölümünden silip yenisini oluşturun. Sırrı kaynak koddan çıkarıp ortam değişkeni ya da gizli yönetim servisinden okuyun, git geçmişindeki kopyayı temizleyin (git filter-repo) ve sızıntı dönemindeki erişim kayıtlarını inceleyin.
- `SEC-SLACK-001`: Belirteci Slack uygulama yönetiminden (OAuth & Permissions) yeniden oluşturup eskisini iptal edin. Sırrı kaynak koddan çıkarıp ortam değişkeni ya da gizli yönetim servisinden okuyun, git geçmişindeki kopyayı temizleyin (git filter-repo) ve sızıntı dönemindeki erişim kayıtlarını inceleyin.
- `CFG-DJG-002`: ALLOWED_HOSTS'a yalniz kendi alan adlarinizi yazin, ornek: ['ornek.com', 'www.ornek.com'].
- `CFG-ENV-001`: Dosyayi .gitignore'a ekleyin, depodan kaldirin (git rm --cached) ve sizmis olabilecek sirlari yenileyin; ornek degerler icin .env.example kullanin.
- `CFG-NGX-003`: autoindex ayarini 'off' yapin (varsayilan) ve yalniz bilincli genel dizinlerde etkinlestirin.
- `CFG-PHP-001`: Uretimde display_errors=Off, log_errors=On ayarlayin ve hatalari error_log dosyasina yazdirin.
- `CFG-SSH-002`: SSH anahtar cifti dagitin ve PasswordAuthentication ayarini 'no' yapin.
- `DEP-TYPO-001`: Paket adini ve yayinciyi dogrulayin; amaclanan populer paketi kullanin.
- `IAC-COMPOSE-003`: network_mode: host yerine özel bir bridge ağı ve gereken portlar için ports eşlemesi kullanın.
- `IAC-DOCKER-001`: Uygulama için yetkisiz bir kullanıcı oluşturun (RUN useradd -r app) ve son aşamada USER app (veya sayısal UID) tanımlayın.
- `IAC-DOCKER-002`: Temel imajı belirli bir sürüm etiketine, tercihen sha256 özetine sabitleyin (örn. python:3.12.4-slim@sha256:...).
- `IAC-DOCKER-010`: SSH yerine docker exec / kubectl exec kullanın; EXPOSE 22 talimatını ve sshd kurulumunu kaldırın.
- `IAC-GHA-003`: Üçüncü taraf action'ları tam 40 karakterlik commit SHA'sına sabitleyin (yanına sürümü yorum olarak yazın); Dependabot ile güncel tutun.
- `IAC-K8S-002`: Kapsayıcı securityContext içinde allowPrivilegeEscalation: false ayarlayın.
- `IAC-K8S-003`: Pod veya kapsayıcı securityContext içinde runAsNonRoot: true ve sıfır olmayan bir runAsUser tanımlayın.
- `IAC-K8S-011`: İmajı sabit sürüm etiketine, tercihen sha256 özetine sabitleyin.
- `IAC-TF-003`: aws_s3_bucket_server_side_encryption_configuration ile SSE-KMS (tercihen) veya SSE-S3 varsayılan şifrelemesi tanımlayın.
- `SEC-GEN-001`: Değeri parolayı değiştirerek geçersiz kılın. Sırrı kaynak koddan çıkarıp ortam değişkeni ya da gizli yönetim servisinden okuyun, git geçmişindeki kopyayı temizleyin (git filter-repo) ve sızıntı dönemindeki erişim kayıtlarını inceleyin.
- `CFG-NGX-001`: http veya server blogunda 'server_tokens off;' ayarlayin.
- `CFG-SSH-005`: X11Forwarding ayarini 'no' yapin; gerekliyse yalniz belirli kullanicilar icin Match blogunda acin.
- `DEMO-DEBUG-001`: Uretimde DEBUG degerini False yapin ya da ortam degiskeninden okuyun.
- `DEP-GIT-001`: Registry'deki imzali/dogrulanmis surumu kullanin; zorunluysa tam commit hash'ine sabitleyin.
- `DEP-PIN-001`: Bagimliligi tam surume sabitleyin (paket==1.2.3) ya da hash'li kilit dosyasi (pip-compile) kullanin.
- `IAC-DOCKER-003`: Yerel dosyalar için COPY kullanın; uzak içerik gerekiyorsa curl/wget ile indirip sağlama toplamını doğrulayın.
- `IAC-DOCKER-005`: apt-get install komutuna --no-install-recommends ekleyin ve ardından /var/lib/apt/lists dizinini temizleyin.
- `IAC-DOCKER-007`: HEALTHCHECK CMD ile uygulamanın canlılık denetimini tanımlayın (örn. HEALTHCHECK CMD curl -f http://localhost/health || exit 1).
- `IAC-K8S-009`: securityContext.readOnlyRootFilesystem: true ayarlayın; yazma gerekiyorsa emptyDir bağlayın.
- `IAC-K8S-010`: resources.limits altında cpu ve memory değerlerini tanımlayın (ve uygun requests ekleyin).
- `IAC-K8S-012`: İş yükleri için özel ad alanları oluşturun ve metadata.namespace ile açıkça belirtin.
- `IAC-TF-011`: logging bloğu veya aws_s3_bucket_logging kaynağı ile erişim günlüklerini ayrı bir kovaya yazdırın.
- `DEMO-TODO-001`: Notu gidermek icin is kaydi acin veya duzeltin.
