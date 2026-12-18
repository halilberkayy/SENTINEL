# SENTINEL

Kapsamı kilitli bir web güvenlik platformu. İki katmanı var: pasif denetim ve Blue Team işleri için **SENTINEL Core**, Ed25519 imzalı operatör lisansıyla açılan aktif testler için **SENTINEL Active**. Her istek hedef hostta kalır; başka alan adlarına ancak `--scope` ile izin verirsen gider. Bir bulgu yalnızca yanıt onu kanıtladığında raporlanır.

[English README](../README.md) · [Kullanım Şartları](KULLANIM_SARTLARI.md) · [Güvenlik](../SECURITY.md) · [Bug bounty akışı](BUG_BOUNTY.md)

> **Yasal uyarı:** SENTINEL'i yalnızca sana ait sistemlerde, yazılı yetki belgesi (SoW/RoE) bulunan testlerde ya da bir bug bounty programının kapsam içi saydığı hostlarda kullan. İzinsiz tarama TCK 243/244 ve uluslararası siber suç mevzuatı kapsamında suçtur. Aktif test modülleri, yetkili bir uzmana imzalanmış Ed25519 lisansı olmadan çalışmaz.

![SENTINEL Ana Operasyon Merkezi](images/web-interface.png)

## Neler var

| Alan | İçerik |
|---|---|
| Tarayıcı | 63 modül, altı profil (`bounty`, `bounty_full`, `recon`, `injection`, `api`, `config`), keşif sonuçlarından takip modüllerini zincirleyen dashboard otomatik modu, aynı hosttaki link ve formların taranması |
| Kanıt | 206 payload vektörü, 188'i otomatik doğrulamalı (yansıma, boolean çifti, zaman gecikmesi, kolon sayısı, OOB, alan yankısı); CI'da çalışan bir tespit benchmark lab'ı (12/12 bulundu, 0/12 yanlış pozitif); OWASP Juice Shop'ta 7/7 ve DVWA'da 6/6 belgelenmiş zafiyet (modül doğrudan uç noktaya yöneltildiğinde), tarama ana sayfadan başladığında 6/7 ve 6/6, bkz. `docs/BENCHMARK.md` |
| Kapsam | Hedef host kilidi, ek alan adları için `--scope`, hariç tutmalı bug bounty program dosyaları, her yönlendirme adımında kapsam kontrolü |
| Playbook | 9 aşamalı senaryo (4 Core, 5 Active), yanlış pozitif elemesi ve kanıt kaydıyla |
| Blue Team | Hardening puanlayıcı, Python AST taint SAST, IaC denetimi, erişim logu analizi, CISA KEV eşleştirme, doğrulanmış Sigma/ModSecurity/Nginx kuralları, Purple Team döngüsü (`sentinel-purple`), SIEM'e gönderim (Splunk HEC, Elasticsearch, Wazuh için JSONL), zamanlanmış fark taraması (`sentinel-monitor`), hash zincirli denetim kaydıyla SQLite geçmişi, SHA-256 kanıt kasası, olay takibi |
| Repo denetimi | `sentinel-audit`: diller arası uç nokta, SAST, gizli anahtar, CI/CD ve tedarik zinciri taraması, CI kapısı (`--fail-on`) |
| Çıktı | JSON, SARIF, Markdown, HTML, PDF ve düz metin; SARIF yüklemesi için GitHub Action (`action.yml`) |
| Arayüz | CLI araçları, yerel web dashboard ve ekip kurulumları için JWT/RBAC korumalı REST API (Docker imajıyla) |

## İki katman nasıl ayrılıyor

Kayıtlı 63 modül iki gruba ayrılır.

**SENTINEL Core** lisans anahtarı olmadan çalışır. 21 pasif ve yapılandırma modülünü kapsar (recon, güvenlik başlıkları, CORS, yanlış yapılandırma, politika dosyaları, JS gizli anahtar taraması, bulut depolama, bağımlılıklar, loglama, pasif AI/LLM uç nokta denetimi). Yanında Blue Team araçları gelir: HTTP/TLS/DNS/SRI sertleştirme, Python AST taint SAST, Dockerfile/Kubernetes/Terraform IaC denetimi, Apache/Nginx erişim logu analizi, CISA KEV 2026 eşleştirme, Sigma/ModSecurity/Nginx kural üretimi ve gizli bilgileri otomatik maskeleyen SHA-256 kanıt kasası.

**SENTINEL Active** kalan 42 modülü kapsar: 37 aktif test modülü ve beş üçüncü parti araç sarmalayıcısı (`nmap`, `nuclei`, `ffuf`, `gobuster`, `nikto`). Lisans kontrolü `ScannerEngine`, CLI ve HTTP API katmanlarında çevrimdışı Ed25519 imzasıyla (`SENTINEL-LIC-V1`) yapılır. Lisansların süresi, isteğe bağlı alan adı kısıtı (`--domain`) ve yerel iptal listesi vardır. Alan adı kısıtlı bir lisans her `--scope` alan adını da bir wildcard ile kapsamalıdır; kapsamıyorsa tarama başlamaz.

## Kapsam kilidi

HTTP istemcisi, hiçbir modül çalışmadan önce hedef hosta bağlanır. Başka bir hosta gidecek istek gönderilmeden düşürülür; oraya yönlendiren bir redirect de öyle. Yönlendirmeler tek tek izlenir ve her adım kapsamla karşılaştırılır. Tek istisna hedefin `www` kardeşi: `example.com` `www.example.com`'a (ya da tersine) yönlendiriyorsa o host da kapsama girer, çünkü aynı site kanonik bir yönlendirmenin arkasındadır. Başka her alan adı için yine `--scope` gerekir ve bir bug bounty program filtresi www kardeşini de reddedebilir. Yönlendirme başka bir hosta geçerse, `https`'ten `http`'ye düşerse ya da port değiştirirse oturum çerezi, `Authorization` başlığı ve `--header`/`--bearer` ile verilen başlıklar önce silinir. Kapsam dışına giden yönlendirme, modüle 3xx yanıtın kendisi olarak döner.

## Kanıt, tahmin değil

Her bulgu nasıl kanıtlandığını söyler. Her denemeyi temiz bir taban yanıtla karşılaştırır:

| Doğrulayıcı | Kanıt biçimi |
|---|---|
| `reflection` | Vektör tarayıcının çalıştırdığı bir noktaya ulaştı (HTML gövdesi, attribute kırılması, script string kırılması), tehlikeli karakterler kaçışlanmadan |
| `boolean_pair` | TRUE varyantı temiz sayfaya benziyor, FALSE kardeşi ayrışıyor; ya da kontrol sabitken durum kodu değişiyor |
| `time_delay` | Gecikme tekrarlarda da var ve aynı sözdizimi gecikmesiz gönderildiğinde yok |
| `column_count` | NULL merdiveni UNION kolon sayısını buluyor, o kolona konan işaret tek başına görünüyor |
| `oob` | Hedef geri çağrı hostunu aradı; yanıt ayrıştırması yok |
| `field_echo` | Arayüzün hiç göndermediği bir alan veri olarak geri döndü (mass assignment) |

Kör vektörler (SSRF, kör XXE, kör komut enjeksiyonu) bir geri çağrı hostu ister:

```bash
export SENTINEL_OOB_BASE_URL=https://<tunnel-host>/oob
```

Tanımlı değilse OOB vektörleri kanıtsız raporlanmak yerine atlanır.

## Kimlikli taramalar, proxy ve içe aktarma

Cookie kopyalamak yerine giriş formundan oturum açılabilir. CSRF token gibi gizli alanlar
kimlik bilgileriyle birlikte gönderilir. `--login-check`, yalnızca oturum açılmış sayfada
görünen bir metni belirtir; şifre yanlışsa tarama giriş sayfasını taramak yerine durur:

```bash
export APP_PASSWORD=...
sentinel -u https://app.example.com/account --profile injection --no-interactive \
  --login-url https://app.example.com/login \
  --login-field email=tester@example.com --login-field password=env:APP_PASSWORD \
  --login-check "Sign out"
```

İkinci bir hesap verilirse `bola_scanner` nesne seviyesinde yetkiyi sınar. Birinci hesabın
açabildiği her nesne URL'si ikinci hesapla ve anonim olarak yeniden istenir. Bulgu için
ikinci hesabın sahibin gördüğünü alması, anonim isteğin ise alamaması gerekir:

```bash
sentinel -u https://app.example.com/account -m bola_scanner --no-interactive \
  --login-url https://app.example.com/login \
  --login-field email=alice@example.com --login-field password=env:ALICE_PASSWORD \
  --alt-login-field email=bob@example.com --alt-login-field password=env:BOB_PASSWORD
```

Link taraması varsayılan olarak açıktır; `--no-crawl` yalnızca verilen URL'ye bakar. Her
tarama için tek bir site haritası çıkarılır ve bütün modüller onu paylaşır: sorgu dizeleri
ve formlarıyla birlikte en fazla 30 aynı-host sayfası, ayrıca sitenin kendi JS paketlerinde
geçen API yolları ve parametreli linkler. Tek sayfalık uygulamalar bu yolları HTML'de değil
o paketlerde tutar. Oturumu kapatan ya da veri değiştiren linkler (logout, sign-out,
delete) açılmaz. Tek URL'ye bakan modüller (CORS, hata ifşası, open redirect, CSRF) site
haritasından kendilerine uygun birkaç URL'de de çalışır ve bu bulgular URL'lerini kaydeder.
Büyük bir sitede modül başına varsayılan 45 saniye yetmez; `scanner.module_budget_seconds`
ile artırılır.

`--import` yüzeyi bir OpenAPI/Swagger dosyasından, HAR kaydından ya da Burp XML dışa
aktarımından besler; böylece hiçbir sayfanın link vermediği API uçları da test edilir.
`--proxy` her isteği Burp Suite, Caido ya da ZAP üzerinden geçirir (proxy TLS'i yeniden
imzalıyorsa `--insecure`). Kapsam kontrolü istek proxy'ye ulaşmadan önce yapılır.

## Bug bounty akışı

Program kapsamı bir dosyada tutulur ve her tarama ona göre denetlenir. Ayrıntı: [BUG_BOUNTY.md](BUG_BOUNTY.md).

```bash
sentinel-program add optus --name "Optus Managed Bug Bounty" \
  --domain optus.com.au --wildcard "*.optus.com.au" \
  --exclude status.optus.com.au --reward 150-5000 \
  --platform bugcrowd --header "X-Bug-Bounty: your-handle"

sentinel-program check optus https://app.optus.com.au/login   # çıkış 0: kapsam içi
sentinel-program check optus https://status.optus.com.au      # çıkış 1: hariç

sentinel-program scan optus -p injection --out-file reports/optus.json
```

Kapsam elle yazılmak yerine içe aktarılabilir (HackerOne API için
`HACKERONE_API_USERNAME` / `HACKERONE_API_TOKEN`, `INTIGRITI_API_TOKEN` ile Intigriti
Researcher API, `BUGCROWD_API_TOKEN` ile Bugcrowd Hacker API, HackerOne kapsam CSV'si ya da
YesWeHack ve diğerleri için düz metin listesi;
`--brief` programın kurallarından hız sınırını ve tanıtım başlıklarını okur). Sonra tarama rapor taslaklarına çevrilir. Kapsam
dışı, kesin olmayan (`tentative`) ya da programın defterinde zaten bulunan bulgular için
taslak yazılmaz; kendi raporunun tekrarını göndermenin önüne böyle geçilir:

```bash
sentinel-program import-scope --id acme --handle acme          # HackerOne
sentinel-program import-scope --id acme --bugcrowd acme-bb     # Bugcrowd (--bugcrowd-region eu)
sentinel-program report acme --scan reports/acme.json --min-severity medium
sentinel-program mark acme <draft-id> --status submitted --link <report-url>
sentinel-program ledger acme
```

`program scan` kapsam dışı hedefi ilk istekten önce reddeder ve programı HTTP istemcisine filtre olarak kurar. Hariç tutulan hostlar, bir wildcard onları kapsasa ya da bir yönlendirme oraya gitse bile hiç istek almaz. Hariç tutulan IP ve CIDR aralıkları, bağlantı açılırken çözümlenen her adrese karşı yeniden kontrol edilir; programın `rate_limit` değeri her denemeyi ve yönlendirme adımını sınırlar. Ayrıntılar `docs/BUG_BOUNTY.md` içinde. Kanıt URL'si program dışında kalan bulgular da rapordan çıkarılır ve kaç tane olduğu özetlenir.

## Blue Team entegrasyonları

- `sentinel-purple --scan scan.json --log access.log`, taramanın kanıtladığı saldırıları
  erişim loguna karşı oynatır ve log analizcisinin, Sigma ve ModSecurity kurallarının
  hangilerini yakaladığını raporlar. Üretilen kurallar CI'da gerçek motorlarda da sınanır:
  OWASP CRS ile ModSecurity v3, pySigma ile derlenmiş Sigma sorgularıyla Elasticsearch ve
  `wazuh-logtest` (`docs/BENCHMARK.md`).
- Her bulgu yapılandırılan SIEM'e gider: `SENTINEL_SPLUNK_HEC_URL` +
  `SENTINEL_SPLUNK_HEC_TOKEN`, `SENTINEL_ELASTIC_URL` + `SENTINEL_ELASTIC_API_KEY` ya da
  `SENTINEL_SIEM_JSONL` (Wazuh agent'ı, Filebeat ya da Vector için 0600 izinli dosya).
  Olaylar Elastic Common Schema alan adlarını kullanır. `deploy/wazuh/sentinel_rules.xml`
  bunları önem derecesine göre Wazuh uyarısına çevirir.
- `sentinel-monitor -u https://app.example.com --every 6h` taramayı zamanlar ve yalnızca
  bir önceki çalıştırmadan bu yana yeni çıkan bulgular için uyarı verir. İlk çalıştırma
  taban çizgisini kaydeder; SIEM olayları hangi bulgunun yeni olduğunu belirtir.
  `deploy/monitor/` altında systemd, cron, Kubernetes ve compose şablonları var.
- `SENTINEL_SCAN_STORE=sqlite` tarama geçmişini SQLite'ta tutar. Yalnızca eklenebilen
  denetim kaydının satırları SHA-256 ile zincirlenir; `GET /api/audit` kaydı ve zincirin
  hâlâ doğrulanıp doğrulanmadığını gösterir. `SENTINEL_AUDIT_ANCHOR` başka bir makinede ya
  da birimde yalnızca eklenebilen bir dosyayı gösterirse, veritabanını düzenleyip zinciri
  baştan kuran birinin zinciri doğrulamadan geçemez.

## Otonom playbook'lar

`sentinel-playbook` aşamalı senaryoları sırayla çalıştırır; sonunda yanlış pozitif elemesi, savunma kuralları ve SHA-256 kanıt kaydı üretir.

| Playbook ID | Senaryo | Aşama | Modül | Sürüm |
|---|---|---:|---:|---|
| `corporate_perimeter_audit` | Dış yüzey ve sertleştirme | 4 | 13 | Core |
| `ai_llm_cloud_audit` | AI/LLM, MCP ve bulut yüzeyi | 3 | 9 | Core |
| `compliance_owasp_baseline` | OWASP 2025/2026 ve uyumluluk ön denetimi | 3 | 11 | Core |
| `api_posture_review` | Pasif REST, GraphQL ve JWT incelemesi | 2 | 7 | Core |
| `corporate_web_pentest` | Yetkili OWASP Top 10 web testi | 3 | 16 | Active |
| `api_microservices_pentest` | Yetkili REST, GraphQL, gRPC ve WebSocket testi | 3 | 15 | Active |
| `infra_network_edge_pentest` | Port, kenar servisleri ve üçüncü parti araç zinciri | 3 | 11 | Active |
| `fintech_ecommerce_pentest` | Kimlik, race condition, enjeksiyon, mass assignment | 3 | 15 | Active |
| `bounty_recon_to_report` | Bug bounty: yüzey → enjeksiyon → mantık → OOB | 4 | 22 | Active |

![SENTINEL Otonom Playbooklar](images/playbooks.png)

## Hızlı başlangıç

Python 3.10 veya üstü gerekir.

```bash
git clone https://github.com/halilberkayy/SENTINEL.git
cd SENTINEL
pip install -e .

# Web dashboard (varsayılan: 127.0.0.1:8000)
python3 web_app.py

# REST API (JWT korumalı, varsayılan: 127.0.0.1:8000)
scanner-api

# CLI'dan pasif temel tarama
sentinel -u https://hedef.com --profile bounty --no-interactive

# Playbook'ları listele ve çalıştır
sentinel-playbook list
sentinel-playbook run corporate_perimeter_audit -u https://hedef.com

# Çevrimdışı repo denetimi
sentinel-audit . --format md --out repo_audit.md --fail-on high
```

### Giriş noktaları ve güvenli varsayılanlar

- Yerel dashboard (`web_app.py`) yalnızca loopback adresine bağlanır. Başka bir arayüze açmak için `--allow-remote` (ya da `SENTINEL_WEB_ALLOW_REMOTE=true`) ve en az 24 karakterlik `SENTINEL_WEB_AUTH_TOKEN` ya da `SENTINEL_JWT_SECRET` gerekir; eksikse başlangıç ve `/api/*`, `/ws` kapalı kalır.
- Tokensız yerel modda dashboard, tarayıcıda açık başka sayfalardan gelebilecek isteklere karşı korunur: yalnızca `Host` başlığı loopback olan istekleri kabul eder (ek host için `SENTINEL_WEB_ALLOWED_HOSTS`), farklı kökenden gelen veri değiştiren istekleri ve WebSocket bağlantılarını reddeder, her sayfayı yalnızca kendi script'lerine izin veren bir CSP ile sunar. Taranan hedeften gelen değerler ekrana basılmadan önce HTML kaçışlanır.
- REST API (`scanner-api`) `/api/v1/*` için JWT ister; token yoksa ya da geçersizse `401` döner. `SENTINEL_API_HOST` verilmedikçe `127.0.0.1`'e bağlanır; otomatik yeniden yükleme yalnızca `ENVIRONMENT=development` ya da `SENTINEL_API_RELOAD=1` ile açılır. Docker imajı `0.0.0.0` ile çalışır.
- Harici AI raporlama varsayılan olarak kapalıdır. Açmak için `SENTINEL_AI_OPT_IN=true` ve istekte `opt_in_external_ai=true` gerekir; gönderilen özetten sorgu parametreleri, gizli bilgiler, ham başlıklar, çerezler ve ham kanıt çıkarılır.

### Lisans yönetimi

```bash
# Yönetici makinesi: imza anahtar çifti ve yerel yönetici lisansı
sentinel-license admin-init --holder "Ad Soyad" --email "admin@firma.com"

# Yetkili uzman için alan adına kilitli lisans
sentinel-license issue \
  --holder "Yetkili Uzman" \
  --email "uzman@firma.com" \
  --days 90 \
  --domain "hedef.com" --domain "*.hedef.com"

# Verilen lisansları listele, gerekirse iptal et
sentinel-license list-issued
sentinel-license revoke LIC-XXXXXXXXXXXX --reason "Angajman bitti"
```

Özel imza anahtarını (`config/license_private.pem`) yalnızca lisans veren makinede tut. `.pem`, `.lic` ve kurum içi `.pdf` dosyaları `.gitignore` ile engellidir. İptaller `config/revoked_licenses.json` üzerinden yerel olarak uygulanır; çevrimdışı dağıtım için [SECURITY.md](../SECURITY.md#offline-license-revocation-model).

## Kapsam dışı

Webshell yükleme, veri sızdırma, parola kırma, kalıcılık, C2 ve trafik gizleme SENTINEL'in işi değil. Araç tespit eder, doğrular, ilişkilendirir ve raporlar.

## Doğrulama

```bash
poetry run ruff check src tests scripts benchmarks
poetry run black --check src tests scripts benchmarks
python3 scripts/sync_requirements.py --check
poetry run pytest tests/ -o addopts= -q
```

## Kullanım şartları

SENTINEL'i kullanmak [KULLANIM_SARTLARI.md](KULLANIM_SARTLARI.md) dosyasını kabul etmek demektir: her hedef için yazılı yetki, güncel kapsam dosyaları, paylaşılmayan lisanslar ve bulguların sistem sahibine bildirilmesi. Bunlar aracı çalıştırmanın kurallarıdır; lisansın verdiği hiçbir hakkı geri almaz.

## Lisans

[Apache License 2.0](../LICENSE), Telif Hakkı 2024-2026 Halil Berkay Şahin. Ayrıca bkz. [NOTICE](../NOTICE).

Aktif modülleri açan Ed25519 lisans kontrolü kodun bir parçasıdır, satış lisansı değildir: aktif testi kimin hangi alan adlarında çalıştırabileceğini kaydeder. Apache-2.0, kodun her yeri gibi bu kontrolü de değiştirmene izin verir.
