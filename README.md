![SMRecon](assets/banner.png)

# SMRecon

أداة **Recon** (استطلاع) بسيطة وقوية، مكتوبة بـ **Python** من غير أي مكتبات خارجية. بتشتغل على أي جهاز فيه Python 3.8 أو أحدث، من غير `pip install` ولا حاجة.

لما تشغّلها بتفتح بشاشة ترحيب فيها اسمها بحروف بلوك كبيرة، النسخة، واسمك — وبعدها تبدأ الشغل.

بتعمل اللي أي **Red Team** بيعمله في أول ربع ساعة من أي شغل: تجمع الـ **DNS**، تدوّر على الـ **subdomains**، تفحص الـ **HTTP** والـ **TLS**، تفحص الـ **ports**، تدوّر على **subdomain takeover**، وتطلع تقرير **JSON + HTML + PDF** بالنتايج.

> الأداة دي بتشتغل على الأسماء اللي انت مالكها أو مسموح لك تختبرها بس. في `.env` فيه قايمة `ALLOWED_TARGETS`، وأي تارجت برّاها الأداة بترفضه قبل ما تلمس الشبكة.

---

## السكرين شوتس من تشغيل حقيقي

كل الدليل هنا من **هدف اختبار محلي** (`tests/lab_server.py`) فيه ثغرات مزروعة عن قصد — مش من موقع حقيقي على الإنترنت. ده مقصود: الأداة بتثبت نفسها على هدف معروف محتواه، مش على نظام حد تاني.

**1) الترمينال:**

![SMRecon terminal run](assets/terminal.png)

**2) تقرير الـ HTML — الملخص والملاحظات (نفس تشغيل الاب):**

![SMRecon report overview](assets/report-overview.png)

**3) تقرير الـ HTML — الجداول والتفاصيل:**

![SMRecon report details](assets/report-details.png)

**4) تشغيل على هدف اختبار محلي (tests/lab_server.py) — كل وحدة بتلاقي حاجة:**

![SMRecon lab run](assets/terminal-lab.png)

**5) قسم Assessment Confidence & Limitations في التقرير:**

![Assessment Confidence and Limitations](assets/report-confidence.png)

**6) اختبارات القبول — 15/15:**

![Acceptance tests](assets/acceptance.png)

**7) تقرير الـ PDF (أول صفحة) — بيتولد في نفس التشغيل:**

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

## التشغيل التفاعلي (من غير أي أوامر)

```bash
python smrecon.py
```

من غير أي flag الأداة بتفتح **قائمة تفاعلية** فيها كل الإعدادات، وبتغيّر أي حاجة برقم، وبعد كل تغيير القايمة بتترسم تاني بالإعداد الجديد، وفي الآخر تختار **11** يشتغل الفحص ويرجعك للقايمة بنتايج ومسارات التقرير.

![Interactive menu](assets/menu.png)

بعد ما تغيّر إعدادات:

![Settings changed](assets/menu-settings.png)

- **0** يخرج، و **12** يطبع نفس شرح `--help`.
- **Ctrl+C** وقت الفحص بيلغي ويرجعك للقايمة.
- بيشتغل بـ `input()` عادي، فمفيش curses ولا مكتبات — يشتغل من كيبورد الموبايل في Termux، وعلى شاشة ضيقة بيستبدل حروف البلوك بسطر بسيط.
- كل اللي بيتعمل من القايمة بيمشي على **نفس الكود** بتاع الـ flags: نفس حماية النطاق، نفس الـ IP pinning، ونفس قواعد v2.1. مفيش أي طريق مختصر.

## الـ help

![Help output](assets/help.png)

`--help` مقسّم لأقسام (target and scope / scan options / output / configuration / examples / authorized use)، وكل flag مكتوب معاه معناه والقيمة الافتراضية والقيم المقبولة. و`--version` بيطبع النسخة.

## التشغيل بالأوامر

```bash
git clone https://github.com/MohamedAbuAl-Saud/SMRecon.git
cd SMRecon
cp .env.example .env
python smrecon.py -t example.com
```

`cp .env.example .env` بيعمل نسخة من الإعدادات الافتراضية، وبعدها تعدّل فيها اللي تحبه. ملف `.env` مش مرفوع على الريبو، فمن غيره الأداة بتشتغل بالإعدادات الافتراضية اللي في الكود.

من غير أي تثبيت. لو عايز تحدد التارجت من سطر الأوامر:

```bash
python smrecon.py -t example.com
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

## الثقة والحدود

كل ملاحظة في التقرير ليها **درجة ثقة**، ودي اللي بتمنع إن كل مؤشر يتحول لثغرة مؤكدة:

| الثقة | معناها |
| --- | --- |
| **Confirmed** | اتأكدنا منها بدليل خام من السيرفر نفسه |
| **Potential** | تطابق محتمل (زي CVE من NVD على نسخة) ومحتاج تحقق |
| **Informational** | ملاحظة مفيدة بس مش خطر، وملهاش CVSS |
| **Not Verified** | حاجة ما اتنفحصتش أو مصدرها كان مش متاح، وده مكتوب في التقرير |

وفي قسم كامل اسمه **Assessment Confidence & Limitations** بيفصل الأربع خانات ويقول حدود الفحص: إيه اللي ما اتغطاش، وإيه اللي الشبكة منعته، وإن مفيش استغلال ولا دخول على أي منطقة محمية.

## CVSS و CVE

- كل ملاحظة ليها **CVSS 3.1 vector** حقيقي، والـ score بيتحسب من الـ vector بقواعد الـ spec (مش رقم مكتوب بالإيد).
- الـ CVSS **منفصل** عن تصنيف الأداة الداخلي، والملاحظات اللي مينفعش تتقييم بتتكتب **not scored**.
- تطابق الـ CVE بيتم بـ **CPE** واستعلام **NVD** مع احترام نطاقات النسخ، والنتيجة بتتكتب **Potential CVE match** — مش ثغرة مؤكدة.
- لو NVD مش متاح، الأداة بتكمل بالـ cache المحلي وبتسجل ده في **Not Verified**.

## حماية النطاق

- **IP pinning:** الاسم بيتحول لعناوين مرة واحدة، وكل اتصال بيتأكد إنه رايح لنفس العنوان.
- العناوين الخاصة والـ loopback والـ link-local محظورة افتراضيًا (IPv4 و IPv6).
- أي redirect لاسم تاني بيترفض، و`ALLOWED_TARGETS` مش ممكن تتخطى برد DNS.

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
