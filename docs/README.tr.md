# SENTINEL

**Yetkili testler için kapsamı kilitli bir web güvenlik tarayıcısı.** Test etmeye izinli olduğun bir hedefi tarar, her isteği o hostta tutar ve yalnızca kanıtı olan bulguları raporlar: txt, JSON, HTML, Markdown ya da SARIF olarak; CLI'dan, web konsolundan veya GitHub Action'dan.

[English README](../README.md)

> ⚠️ **Sadece izinli olduğun hedefi tara.** Yazılı izin, bir bounty kapsamı ya da sana ait bir sistem.

## Neden SENTINEL

- **Kapsam kilidi.** Tarama yalnızca hedef hosta istek atar. Başka domainlere sadece `--scope` ile adını verirsen gider.
- **Gürültü değil kanıt.** Header, CORS ya da politika dosyası bulgusu, onu kanıtlayan yanıt gerçekten alındıysa çıkar.
- **Güvenli varsayılanlar.** Varsayılan `bounty` profili injection çalıştırmaz. Injection ve SSRF modülleri kayıtlı ama `-m` ile adını vermedikçe kapalı.
- **CI'a uygun.** SARIF çıktısı doğrudan GitHub code scanning'e gider. Action kapalı başarısız olur: bitmeyen bir tarama asla "temiz" sayılmaz.
- **Red ve Blue aynı yerde.** High/critical bulgular aynı web konsolunda sertleştirme skoruna ve takip edilen olaylara dönüşür.

## Hızlı başlangıç

```bash
git clone https://github.com/halilberkayy/SENTINEL.git
cd SENTINEL
poetry install

poetry run sentinel -u https://example.com --no-interactive        # bounty profili
poetry run sentinel -u https://example.com --profile api -o sarif  # başka bir profil, SARIF rapor
poetry run python web_app.py                                       # web konsolu: http://127.0.0.1:8000
```

Raporlar `output/reports/` altına düşer.

## Profiller

| Profil | Ne çalıştırır |
|---|---|
| `bounty` (varsayılan) | recon, güvenlik header'ları, CORS, misconfig, security.txt, robots.txt, JS içindeki secret'lar, open redirect, JWT, GraphQL |
| `recon` | recon, subdomain, robots.txt, security.txt, JS secret'ları, WAF tespiti, header'lar |
| `api` | API, JWT, GraphQL, CORS, rate limit, kimlik doğrulama |
| `config` | header'lar, misconfig, CORS, CSRF, security.txt, robots.txt, bulut depolama |

**Tasarımı gereği kapsam dışı:** webshell yükleme, veri sızdırma, parola kırma, kalıcılık, C2 ve istemciyi gizleyen trafik. SENTINEL bulur ve raporlar, silah hâline getirmez.

GitHub Action kullanımı, CLI referansı ve geliştirme adımları için [İngilizce README](../README.md).

Lisans: [MIT](../LICENSE)
