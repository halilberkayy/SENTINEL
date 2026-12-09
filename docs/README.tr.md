# SENTINEL

Kapsamı kilitli web güvenlik ve savunma platformu. İki katmandan oluşur: pasif denetim ve Blue Team operasyonları için **SENTINEL Core**, yalnızca Ed25519 imzalı lisansla açılan yetkili aktif testler için **SENTINEL Licensed**. Tarama sırasında tüm istekler hedef hostta kalır; başka alan adlarına ancak `--scope` ile izin verirsen gider.

[English README](../README.md)

> **Yasal uyarı:** SENTINEL'i yalnızca mülkiyeti sana ait sistemlerde, yazılı yetki belgesi (SoW/RoE) bulunan kurumsal testlerde veya geçerli bug bounty kapsamlarında kullan. İzinsiz tarama ve aktif testler TCK 243/244 ve uluslararası siber suç mevzuatı kapsamında suçtur. Aktif test modülleri, yetkili uzman adına imzalanmış Ed25519 lisansı olmadan çalışmaz.

![SENTINEL Ana Operasyon Merkezi](images/web-interface.png)

## İki katman nasıl ayrılıyor?

Kayıtlı 52 modül iki grupta toplanır.

**SENTINEL Core** lisans anahtarı olmadan doğrudan çalışır. 20 pasif ve yapılandırma modülünü (recon, güvenlik başlıkları, CORS, misconfig, politika dosyaları, JS gizli anahtar taraması, bulut depolama, bağımlılıklar, loglama ve pasif AI/LLM uç nokta denetimi) kapsar. Buna ek olarak Blue Team tarafında aktif Hardening (HTTP başlıkları, TLS, HTTP'den HTTPS'e yönlendirme, SRI, DNS SPF/DMARC/CAA, `security.txt`), Python AST taint SAST, Dockerfile/Kubernetes/Terraform IaC denetimi, Apache/Nginx erişim logu analizi, CISA KEV 2026 eşleştirme, Sigma/ModSecurity/Nginx kural üretimi ve SHA-256 kanıt kasası yer alır.

**SENTINEL Licensed**, kalan 32 aktif test modülünü ve üçüncü parti araç sarmalayıcılarını (`nmap`, `nuclei`, `ffuf`, `gobuster`, `nikto`) açar. Lisans kontrolü `ScannerEngine`, CLI ve HTTP API katmanlarında çevrimdışı Ed25519 imzasıyla (`SENTINEL-LIC-V1`) yapılır. Her lisans için süre, opsiyonel domain kapsamı (`--domain`) ve yerel iptal desteği bulunur.

## Otonom kurumsal playbook'lar

Her değerlendirmede modülleri tek tek seçmek yerine `sentinel-playbook` ile aşamalı senaryoları sırayla çalıştırabilirsin. Bitişte yanlış pozitif elemesi (Critic), savunma kuralları ve SHA-256 kanıt kaydı otomatik üretilir.

| Playbook ID | Senaryo | Aşama | Modül | Sürüm |
|---|---|---:|---:|---|
| `corporate_perimeter_audit` | Dış yüzey ve sertleştirme denetimi | 4 | 13 | Core |
| `ai_llm_cloud_audit` | 2026 AI/LLM, MCP ve bulut yüzeyi | 3 | 9 | Core |
| `compliance_owasp_baseline` | OWASP 2025/2026 ve uyumluluk ön denetimi | 3 | 11 | Core |
| `api_posture_review` | Pasif REST, GraphQL ve JWT incelemesi | 2 | 7 | Core |
| `corporate_web_pentest` | Yetkili OWASP Top 10 web sızma testi | 3 | 14 | Licensed |
| `api_microservices_pentest` | Yetkili REST, GraphQL, gRPC ve WebSocket testi | 3 | 13 | Licensed |
| `infra_network_edge_pentest` | Port, kenar servisleri ve 3. parti araç zinciri | 3 | 10 | Licensed |
| `fintech_ecommerce_pentest` | Kimlik, rate limit, race condition ve enjeksiyon | 3 | 14 | Licensed |

![SENTINEL Otonom Playbooklar](images/playbooks.png)

## Hızlı başlangıç

Python 3.10 veya üstü gerekir.

```bash
git clone https://github.com/halilberkayy/SENTINEL.git
cd SENTINEL
pip install -e .

# Web konsolunu başlat (http://127.0.0.1:8000)
python3 web_app.py

# Admin kurulumu (Ed25519 anahtar çifti ve yerel Enterprise lisans)
sentinel-license admin-init --holder "Ad Soyad" --email "admin@firma.com"

# Yetkili uzman için domain kapsamına kilitli lisans üret
sentinel-license issue \
  --holder "Yetkili Uzman" \
  --email "uzman@firma.com" \
  --days 90 \
  --domain "hedef.com" --domain "*.hedef.com"

# Otonom playbook'ları listele ve çalıştır
sentinel-playbook list
sentinel-playbook run corporate_perimeter_audit -u https://hedef.com
```

Özel imza anahtarını (`config/license_private.pem`) yalnızca kendi yönetici makinende sakla. `.pem`, `.lic` ve kurum içi `.pdf` dosyaları `.gitignore` ile engellenmiştir.

## Kapsam dışı

Webshell yükleme, veri sızdırma, parola kırma, kalıcılık, C2 ve trafik gizleme SENTINEL'in kapsamı dışındadır. Araç tespit eder, doğrular ve raporlar.

## Lisans

[SENTINEL Dual-Tier Source-Available & Commercial License](../LICENSE), Telif Hakkı 2024-2026 Halil Berkay Şahin.
