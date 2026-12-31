![SMRecon](assets/banner.png)

# SMRecon

أداة **Recon** (استطلاع) بسيطة وقوية، مكتوبة بـ **Python** من غير أي مكتبات خارجية. بتشتغل على أي جهاز فيه Python 3.8 أو أحدث، من غير `pip install` ولا حاجة.

لما تشغّلها بتفتح بشاشة ترحيب فيها اسمها بحروف بلوك كبيرة، النسخة، واسمك — وبعدها تبدأ الشغل.

بتعمل اللي أي **Red Team** بيعمله في أول ربع ساعة من أي شغل: تجمع الـ **DNS**، تدوّر على الـ **subdomains**، تفحص الـ **HTTP** والـ **TLS**، تفحص الـ **ports**، تدوّر على **subdomain takeover**، وتطلع تقرير **JSON + HTML + PDF** بالنتايج.

> الأداة دي بتشتغل على الأسماء اللي انت مالكها أو مسموح لك تختبرها بس. في `.env` فيه قايمة `ALLOWED_TARGETS`، وأي تارجت برّاها الأداة بترفضه قبل ما تلمس الشبكة.

---

## السكرين شوتس من تشغيل حقيقي

الأداة اتجربت على موقعي الشخصي `mohamed-abualsaud.vercel.app`، ودي النتيجة الحقيقية:

**1) الترمينال:**

![SMRecon terminal run](assets/terminal.png)

**2) تقرير الـ HTML — الملخص والملاحظات:**

![SMRecon report overview](assets/report-overview.png)

**3) تقرير الـ HTML — الجداول والتفاصيل:**

![SMRecon report details](assets/report-details.png)

**4) تشغيل على هدف اختبار محلي (tests/lab_server.py) — كل وحدة بتلاقي حاجة:**

![SMRecon lab run](assets/terminal-lab.png)

**5) تقرير الـ PDF (أول صفحة) — بيتولد في نفس التشغيل:**

![SMRecon PDF report](assets/report-pdf.png)

---

## بيعمل إيه بالظبط

| المرحلة | اللي بيحصل |
| --- | --- |
| **1. DNS** | عميل DNS مكتوب من الصفر: A, AAAA, CNAME, NS, MX, TXT, SOA, CAA، ومعاه محاولة **zone transfer (AXFR)** على سيرفرات الـ NS |
| **2. Subdomains** | شهادات الـ **Certificate Transparency** (crt.sh, Cert Spotter, HackerTarget) + wordlist + permutations، مع كشف **wildcard DNS** عشان ميجيبش نتايج وهمية |
| **3. HTTP + TLS** | الحالة والعنوان والتقنيات، ومعاه **TLS audit** كامل: النسخ المدعومة (1.0 → 1.3)، الشفرات الضعيفة (RC4/3DES/NULL)، الشهادة وصلاحيتها، و **grade** من A+ لـ F |
| **4. Ports** | فحص **TCP** (top ports أو **65535 بورت كاملة** أو رينج)، ومع كل بورت مفتوح **service و version detection** من البانر والبروتوكول، وكمان **UDP** على البورتات المشهورة |
| **5. Web surface** | 10 security headers، أعلام الكوكيز (Secure/HttpOnly/SameSite)، الـ HTTP methods و TRACE، **robots.txt و sitemap**، بصمة التقنيات والـ **WAF/CDN**، **path enumeration** (.git, .env, backups, configs, admin panels) مع تحقق من المحتوى، **CORS**، و **open redirect** |
| **6. Checks** | **subdomain takeover** بـ 26 بصمة خدمة، **S3 buckets** (public listing / اسم متاح)، خدمات مكشوفة على البورتات (Redis, Docker, RDP...)، وتلميحات **CVE** حسب النسخة |
| **7. Scoring + Reports** | كل ملاحظة ليها **CVSS score** و**دليل خام** و**خطوة إصلاح**، ودرجة خطر نهائية، وتقرير **JSON + HTML + PDF** |

---

## النتيجة على موقعي

| الحاجة | النتيجة |
| --- | --- |
| درجة الخطر | **20 / 100** — Grade **C** |
| عدد الملاحظات | 8 |
| IPs | `64.29.17.3`, `216.198.79.3` (Vercel) |
| TLS | Google Trust Services، TLSv1.3، صالحة لحد 31 مارس 2027 |
| البورتات المفتوحة | 80 و 443 بس |
| Subdomain takeover | نضيف، مفيش CNAME معلّق |

أهم الملاحظات الحقيقية: **مفيش Content-Security-Policy** (Medium)، و**CORS مفتوح للكل** (`access-control-allow-origin: *`)، و**مفيش** `X-Frame-Options` و `Referrer-Policy` و `X-Content-Type-Options` (Low)، والسيرفر بيعلن نفسه (`server: Vercel`) — ودي معلومة بسيطة بس بتساعد أي حد بيستهدف الموقع.

---

## التشغيل

```bash
git clone https://github.com/MohamedAbuAl-Saud/SMRecon.git
cd SMRecon
python smrecon.py
```

من غير أي تثبيت. لو عايز تحدد التارجت من سطر الأوامر:

```bash
python smrecon.py -t mohamed-abualsaud.vercel.app
```

| Flag | بيعمل إيه |
| --- | --- |
| `-t`, `--target` | التارجت (لازم يكون جوه `ALLOWED_TARGETS`) |
| `--full-ports` | فحص **كل الـ 65535 بورت** بدل الـ top ports |
| `--port-range 1-1024` | رينج مخصص، أو `80,443,8000-8100` |
| `--no-ports` | يطنّش فحص البورتات |
| `--no-subdomains` | يطنّش مرحلة الـ subdomains |
| `--no-web` | يطنّش فحص الويب |
| `--no-cloud` | يطنّش فحص الـ buckets |
| `--output-dir` | مكان التقارير |
| `--color` | `auto` / `always` / `never` |

مثال أعمق فحص:

```bash
python smrecon.py -t example.com --full-ports
```

التقارير بتطلع في `output/` بتلات صيغ في كل تشغيل: `.json` و `.html` و `.pdf`. الـ PDF مكتوب بكود Python من الصفر — مفيش أي مكتبة PDF، وبيستخدم خطوط الـ PDF الأساسية عشان الملف يفضل خفيف وميتفتحش على أي جهاز بمشكلة.

---

## الإعدادات

كل حاجة ممكن تتغير في `.env` — التارجت، عدد الـ threads، الـ timeouts، سيرفرات الـ DNS، البورتات، مصادر الـ passive، والـ wordlist. الشرح بالتفصيل لكل متغير في **[DEVELOPER_GUIDE.md](DEVELOPER_GUIDE.md)**.

---

## الدقة قبل الكمية

الأداة مش بتزوّد ملاحظات عشان تبان كبيرة. القواعد اللي بتمنع الـ false positives:

- **soft-404 baseline:** قبل ما تفحص أي مسار، بتطلب مسار عشوائي وتشوف السيرفر بيرد إيه. أي مسار بيرد بنفس الشكل بيتشال.
- **تحقق من المحتوى:** `.git/HEAD` لازم يبدأ بـ `ref:`، `.env` لازم يكون فيه `=`، الـ zip لازم يبدأ بـ `PK`، غير كده مش ملاحظة.
- **كشف الـ challenge:** لو الـ edge رد بصفحة تحقق (Vercel/Cloudflare checkpoint) الأداة بتقول كده وبتوقف فحص الهيدرز، بدل ما تطلع 10 ملاحظات وهمية من صفحة الـ WAF.
- **wildcard DNS:** لو كل اسم تحت الدومين بيرد، الـ wordlist بيتقفل والنتايج الوحيدة المعتبرة هي أسماء شهادات الـ CT.
- **CVSS مش تخمين:** كل ملاحظة ليها score محسوب من نوعها وأثرها، والخطورة (critical/high/medium/low/info) بتتحدد من الـ score.

## الأخلاق والقانون

الأداة دي للاختبار المسموح بس. استخدمها على أسماء انت مالكها أو عندك تصريح مكتوب باختبارها. الاستطلاع على أنظمة غيرك من غير إذن مخالف للقانون في مصر وفي كل حتة تقريبًا، ومش مسؤولية المؤلف.

## الرخصة

**MIT** — شوف ملف [LICENSE](LICENSE).

**Mohamed Abualsaud SM** — [@A_Y_TR](https://t.me/A_Y_TR) — [mohamed-abualsaud.vercel.app](https://mohamed-abualsaud.vercel.app)
